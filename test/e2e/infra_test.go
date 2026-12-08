//go:build e2e

/*
Copyright 2026 The Tagwarden Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package e2e

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	mirrorv1 "github.com/r-gawronski/tagwarden/api/v1"
	"github.com/r-gawronski/tagwarden/test/utils"
)

const (
	infraNamespace = "e2e-infra"
	// Test-only credentials of the target registry and the proxy. The
	// bcrypt hash in testdata/infra.yaml matches them.
	e2eUser     = "e2e"
	e2ePassword = "e2e-password"
	// sigArtifactType marks the cosign-style signature referrers.
	sigArtifactType = "application/vnd.dev.cosign.artifact.sig.v1+json"
	// e2eTeam may use the mirror project; e2eOther may not.
	e2eTeam  = "e2e-team"
	e2eOther = "e2e-other"
	// targetHost is the target registry as the sync Jobs see it.
	targetHost = "target.e2e-infra.svc.cluster.local:5000"
	// sourceIP is the fixed ClusterIP of the source Service.
	sourceIP = "10.96.100.100"
	// probeImage runs the NetworkPolicy probe.
	probeImage = "curlimages/curl:8.17.0@sha256:935d9100e9ba842cdb060de42472c7ca90cfe9a7c96e4dacb55e79e560b3ff40"
)

// e2eTarget picks the target registry backend: zot (default), registry2,
// registry3 or harbor. Every backend serves target.e2e-infra:5000 over TLS.
var e2eTarget = cmp.Or(os.Getenv("E2E_TARGET"), "zot")

// distributionImages are the registry:2 and registry:3 images of the target.
var distributionImages = map[string]string{
	"registry2": "docker.io/library/registry:2.8.3" +
		"@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373",
	"registry3": "docker.io/library/registry:3.1.3" +
		"@sha256:29172d09b5bc18e830ee72cb587f969766f6305b479daacab52575e1bbc27469",
}

// targetUser and targetPassword log in to the target registry. The test
// user of the static htpasswd, unless the backend issues its own account.
var (
	targetUser, targetPassword = e2eUser, e2ePassword
	// targetForward is the local address of the target port-forward.
	targetForward string
)

// testCA signs the source and target registry certificates.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA() *testCA {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tagwarden e2e CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	Expect(err).NotTo(HaveOccurred())
	cert, err := x509.ParseCertificate(der)
	Expect(err).NotTo(HaveOccurred())
	return &testCA{cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// leaf returns a PEM server certificate and key for the DNS names, also
// valid for localhost so the test reaches it through a port-forward.
func (ca *testCA) leaf(dnsNames ...string) (certPEM, keyPEM []byte) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	Expect(err).NotTo(HaveOccurred())
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     append(dnsNames, "localhost"),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	Expect(err).NotTo(HaveOccurred())
	keyDER, err := x509.MarshalECPrivateKey(key)
	Expect(err).NotTo(HaveOccurred())
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// remoteOpts trusts the test CA and, with auth, logs in as the test user.
func (ca *testCA) remoteOpts(auth bool) []remote.Option {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	// Token realms (Harbor) name the in-cluster host, which the test cannot
	// resolve: dial the port-forward instead.
	dialer := &net.Dialer{}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == targetHost && targetForward != "" {
			addr = targetForward
		}
		return dialer.DialContext(ctx, network, addr)
	}
	opts := []remote.Option{remote.WithTransport(t)}
	if auth {
		opts = append(opts, remote.WithAuth(&authn.Basic{Username: targetUser, Password: targetPassword}))
	}
	return opts
}

// kubectlApply applies a manifest from stdin, so Secret data never shows
// up in the logged command line.
func kubectlApply(manifest []byte) {
	cmd := exec.Command("kubectl", "apply", "-f", "-")
	cmd.Stdin = bytes.NewReader(manifest)
	_, err := utils.Run(cmd)
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
}

func applySecret(namespace, secretName string, typ corev1.SecretType, data map[string][]byte) {
	b, err := json.Marshal(&corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: secretName},
		Type:       typ,
		Data:       data,
	})
	Expect(err).NotTo(HaveOccurred())
	kubectlApply(b)
}

// portForward forwards a free local port to port 5000 of an e2e-infra
// Service and returns localhost:port. The forward stops with the spec tree.
func portForward(svc string) string {
	cmd := exec.Command("kubectl", "port-forward", "-n", infraNamespace, "svc/"+svc, ":5000")
	out, err := cmd.StdoutPipe()
	Expect(err).NotTo(HaveOccurred())
	Expect(cmd.Start()).To(Succeed())
	DeferCleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	r := bufio.NewReader(out)
	line, err := r.ReadString('\n')
	Expect(err).NotTo(HaveOccurred(), "port-forward to %s did not start", svc)
	// Drain the rest so kubectl never blocks on a full pipe.
	go func() { _, _ = io.Copy(io.Discard, r) }()
	var port int
	_, err = fmt.Sscanf(line, "Forwarding from 127.0.0.1:%d", &port)
	Expect(err).NotTo(HaveOccurred(), "unexpected port-forward output %q", line)
	addr := fmt.Sprintf("localhost:%d", port)
	if svc == "target" {
		targetForward = addr
	}
	return addr
}

// listTargetTags lists the tags of a target repository without the sha256-*
// fallback tags registry:2 and registry:3 get for referrers.
func listTargetTags(repo name.Repository, opts []remote.Option) ([]string, error) {
	tags, err := remote.List(repo, opts...)
	return slices.DeleteFunc(tags, func(t string) bool { return strings.HasPrefix(t, "sha256-") }), err
}

// pushRelease pushes a two-platform index as repo:tag with a cosign-style
// signature referrer and returns the index digest.
func pushRelease(repo name.Repository, tag string, opts []remote.Option) v1.Hash {
	idx := mutate.IndexMediaType(empty.Index, types.OCIImageIndex)
	for _, arch := range []string{"amd64", "arm64"} {
		img := ociImage(types.OCIConfigJSON, randomLayer())
		cf, err := img.ConfigFile()
		Expect(err).NotTo(HaveOccurred())
		cf.OS, cf.Architecture = "linux", arch
		img, err = mutate.ConfigFile(img, cf)
		Expect(err).NotTo(HaveOccurred())
		idx = mutate.AppendManifests(idx, mutate.IndexAddendum{
			Add:        img,
			Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: arch}},
		})
	}
	Expect(remote.WriteIndex(repo.Tag(tag), idx, opts...)).To(Succeed())
	desc, err := partial.Descriptor(idx)
	Expect(err).NotTo(HaveOccurred())

	payload := `{"critical":{"image":{"docker-manifest-digest":"` + desc.Digest.String() + `"}}}`
	sig, ok := mutate.Subject(ociImage(sigArtifactType,
		static.NewLayer([]byte(payload), "application/vnd.dev.cosign.simplesigning.v1+json")), *desc).(v1.Image)
	Expect(ok).To(BeTrue())
	sd, err := sig.Digest()
	Expect(err).NotTo(HaveOccurred())
	Expect(remote.Write(repo.Digest(sd.String()), sig, opts...)).To(Succeed())
	return desc.Digest
}

// ociImage is a one-layer OCI image with the given config media type.
func ociImage(configType types.MediaType, layer v1.Layer) v1.Image {
	img := mutate.ConfigMediaType(mutate.MediaType(empty.Image, types.OCIManifestSchema1), configType)
	img, err := mutate.AppendLayers(img, layer)
	Expect(err).NotTo(HaveOccurred())
	return img
}

func randomLayer() v1.Layer {
	b := make([]byte, 256)
	_, err := rand.Read(b)
	Expect(err).NotTo(HaveOccurred())
	return static.NewLayer(b, types.OCILayer)
}

// cronJobName matches the controller for short names: namespace, mirror and
// the first 8 hex characters of sha256(namespace/name).
func cronJobName(namespace, mirror string) string {
	sum := sha256.Sum256([]byte(namespace + "/" + mirror))
	return namespace + "-" + mirror + "-" + hex.EncodeToString(sum[:])[:8]
}

func getMirror(g Gomega, namespace, mirror string) *mirrorv1.ArtifactMirror {
	out, err := utils.RunOut(exec.Command("kubectl", "get", "artifactmirror", mirror, "-n", namespace, "-o", "json"))
	g.Expect(err).NotTo(HaveOccurred())
	var m mirrorv1.ArtifactMirror
	g.Expect(json.Unmarshal([]byte(out), &m)).To(Succeed())
	return &m
}

// applyFile applies a manifest of testdata after replacing placeholders.
func applyFile(path string, replace map[string]string) {
	b, err := os.ReadFile(path) //nolint:gosec // test-owned path
	Expect(err).NotTo(HaveOccurred())
	for from, to := range replace {
		b = bytes.ReplaceAll(b, []byte(from), []byte(to))
	}
	kubectlApply(b)
}

// harborAdminPassword is test-only, see testdata/target-harbor-values.yaml.
const harborAdminPassword = "e2e-admin-password" //nolint:gosec // test-only

// harborProjects are the target projects of the specs that run on Harbor.
var harborProjects = []string{"mirror", "sbom", "later"}

// deployHarbor installs Harbor as the target from the chart HARBOR_CHART
// (make test-e2e-target downloads and checks it), opens the NetworkPolicy
// for its nginx pod and creates the projects and a robot account. The robot
// holds the permissions the operator documents, no artifact delete.
func deployHarbor(ca *testCA) {
	chart := os.Getenv("HARBOR_CHART")
	Expect(chart).NotTo(BeEmpty(), "HARBOR_CHART is unset, run make test-e2e-target")
	//nolint:gosec // chart is the Makefile-downloaded path
	install := exec.Command("helm", "upgrade", "--install", "target", chart, "-n", infraNamespace,
		"-f", "test/e2e/testdata/target-harbor-values.yaml", "--wait=legacy", "--timeout", "10m")
	_, err := utils.Run(install)
	Expect(err).NotTo(HaveOccurred())
	applyFile("test/e2e/testdata/target-harbor.yaml", nil)

	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	client := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
	}
	base := "https://" + portForward("target") + "/api/v2.0"
	// call sends a JSON request as the Harbor admin and returns the body.
	call := func(path string, body any) (int, []byte) {
		b, err := json.Marshal(body)
		Expect(err).NotTo(HaveOccurred())
		req, err := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(b))
		Expect(err).NotTo(HaveOccurred())
		req.SetBasicAuth("admin", harborAdminPassword)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil
		}
		defer func() { _ = resp.Body.Close() }()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}

	By("creating the Harbor projects")
	for _, p := range harborProjects {
		Eventually(func(g Gomega) {
			status, _ := call("/projects", map[string]any{"project_name": p, "public": false})
			g.Expect(status).To(BeElementOf(http.StatusCreated, http.StatusConflict))
		}, 5*time.Minute, 5*time.Second).Should(Succeed(), "creating Harbor project %s", p)
	}

	By("creating the Harbor robot account")
	perms := make([]map[string]any, 0, len(harborProjects))
	for _, p := range harborProjects {
		access := make([]map[string]string, 0, 6)
		for _, a := range [][2]string{{"repository", "pull"}, {"repository", "push"}, {"artifact", "read"},
			{"tag", "create"}, {"tag", "delete"}, {"tag", "list"}} {
			access = append(access, map[string]string{"resource": a[0], "action": a[1]})
		}
		perms = append(perms, map[string]any{"kind": "project", "namespace": p, "access": access})
	}
	status, out := call("/robots", map[string]any{
		"name": "e2e", "level": "system", "duration": -1, "permissions": perms,
	})
	// Never log the body: it holds the secret.
	Expect(status).To(Equal(http.StatusCreated), "creating the Harbor robot account")
	var robot struct{ Name, Secret string }
	Expect(json.Unmarshal(out, &robot)).To(Succeed())
	Expect(robot.Name).NotTo(BeEmpty())
	targetUser, targetPassword = robot.Name, robot.Secret
}

// deployInfra deploys the registries, the proxy and the NetworkPolicies of
// e2e-infra, the target and proxy Secrets of the operator namespace and the
// tenant namespaces, and waits until the Deployments are available.
func deployInfra(ca *testCA) {
	By("deploying the registries, the proxy and the NetworkPolicies")
	infra, err := os.ReadFile("test/e2e/testdata/infra.yaml")
	Expect(err).NotTo(HaveOccurred())
	kubectlApply(infra)
	hosts := map[string]string{"source": "source.example.internal", "target": "target.e2e-infra.svc.cluster.local"}
	for svc, host := range hosts {
		crt, key := ca.leaf(host)
		applySecret(infraNamespace, svc+"-tls", corev1.SecretTypeTLS,
			map[string][]byte{corev1.TLSCertKey: crt, corev1.TLSPrivateKeyKey: key})
	}

	By("deploying the " + e2eTarget + " target registry")
	switch image, distribution := distributionImages[e2eTarget]; {
	case e2eTarget == "zot":
		applyFile("test/e2e/testdata/target-zot.yaml", nil)
	case distribution:
		applyFile("test/e2e/testdata/target-distribution.yaml", map[string]string{"IMAGE_PLACEHOLDER": image})
	case e2eTarget == "harbor":
		deployHarbor(ca)
	default:
		Fail(fmt.Sprintf("unknown E2E_TARGET %q, want zot, registry2, registry3 or harbor", e2eTarget))
	}

	By("creating the target Secrets in the operator namespace")
	applySecret(namespace, "e2e-ca", corev1.SecretTypeOpaque, map[string][]byte{"ca.crt": ca.pem})
	auth := base64.StdEncoding.EncodeToString([]byte(targetUser + ":" + targetPassword))
	dockerConfig, err := json.Marshal(map[string]any{
		"auths": map[string]any{targetHost: map[string]string{"auth": auth}},
	})
	Expect(err).NotTo(HaveOccurred())
	applySecret(namespace, "target-push", corev1.SecretTypeDockerConfigJson,
		map[string][]byte{corev1.DockerConfigJsonKey: dockerConfig})
	applySecret(namespace, "proxy-auth", corev1.SecretTypeBasicAuth, map[string][]byte{
		corev1.BasicAuthUsernameKey: []byte(e2eUser), corev1.BasicAuthPasswordKey: []byte(e2ePassword),
	})

	By("creating the tenant namespaces")
	kubectlApply([]byte(fmt.Sprintf(`{"apiVersion":"v1","kind":"List","items":[`+
		`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":%q,"labels":{"e2e.tagwarden.dev/team":"true"}}},`+
		`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":%q}}]}`, e2eTeam, e2eOther)))

	By("waiting for the registries and the proxy")
	_, err = utils.Run(exec.Command("kubectl", "wait", "deployment", "--all", "-n", infraNamespace,
		"--for=condition=Available", "--timeout=5m"))
	Expect(err).NotTo(HaveOccurred())
}

// runSync starts a Job from the CronJob of a mirror of the e2e team, as the
// schedule would, and waits until it finishes with the wanted condition
// (Complete or Failed).
func runSync(mirror, job, want string) {
	runSyncIn(e2eTeam, mirror, job, want)
}

// runSyncIn is runSync for a mirror in any namespace.
func runSyncIn(mirrorNamespace, mirror, job, want string) {
	_, err := utils.Run(exec.Command("kubectl", "create", "job", job, "-n", namespace,
		"--from=cronjob/"+cronJobName(mirrorNamespace, mirror)))
	ExpectWithOffset(2, err).NotTo(HaveOccurred())
	EventuallyWithOffset(2, func(g Gomega) {
		out, err := utils.Run(exec.Command("kubectl", "get", "job", job, "-n", namespace,
			"-o", `jsonpath={.status.conditions[?(@.status=="True")].type}`))
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(strings.Fields(out)).To(ContainElement(want))
	}, 5*time.Minute, 2*time.Second).Should(Succeed())
}

// removeLeftovers deletes what an earlier run on the same cluster left
// behind: mirrors, targets, sync Jobs and the test namespaces, so stale
// registry data, CAs or Job names cannot break this run.
func removeLeftovers() {
	By("removing leftovers of an earlier run")
	for _, args := range [][]string{
		{"delete", "artifactmirrors", "--all", "-A", "--ignore-not-found", "--wait"},
		{"delete", "clustermirrortargets", "--all", "--ignore-not-found", "--wait"},
		{"delete", "jobs", "--all", "-n", namespace, "--ignore-not-found", "--wait"},
		{"delete", "namespace", infraNamespace, e2eTeam, e2eOther, "--ignore-not-found", "--wait"},
	} {
		_, err := utils.Run(exec.Command("kubectl", args...))
		Expect(err).NotTo(HaveOccurred())
	}
}

// dumpDiagnostics prints the state the mirror tests depend on.
func dumpDiagnostics() {
	for _, args := range [][]string{
		{"get", "clustermirrortargets,artifactmirrors", "-A", "-o", "yaml"},
		{"get", "cronjobs,jobs,pods", "-n", namespace, "-o", "wide"},
		{"logs", "-n", namespace, "-l", "tagwarden.dev/mirror", "--prefix", "--tail=100"},
		{"logs", "-n", namespace, "-l", "control-plane=controller-manager", "--tail=200"},
		{"get", "pods", "-n", infraNamespace, "-o", "wide"},
		{"logs", "-n", infraNamespace, "deploy/proxy", "--tail=100"},
		{"get", "events", "-A", "--sort-by=.lastTimestamp"},
	} {
		out, err := utils.Run(exec.Command("kubectl", args...))
		_, _ = fmt.Fprintf(GinkgoWriter, "kubectl %s:\n%s\n%v\n", strings.Join(args, " "), out, err)
	}
}
