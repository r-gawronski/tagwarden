# Cloud registry smoke test

ACR, ECR, GAR and Quay cannot run in CI: they need cloud accounts and, for
ACR and ECR, a cluster with a public OIDC issuer. A maintainer runs this
checklist by hand before each final release. rc releases skip it.

Record the result as a pass/fail table, one row per registry, in the body of
the release's changelog pull request. If a result changes what
[features.md](../features.md#registries-for-untag-and-prune) says, update the
row in the same pull request.

## Steps for every registry

Use a throwaway repository or project on the registry, and delete it at the
end.

1. **Target auth.** Mirror `ghcr.io/r-gawronski/tagwarden:<rc>` with
   `keepLatest: 1`. The image carries cosign bundles and SBOM attestations,
   so the copy covers referrers. Check `status.synced` and that the
   referrers arrived (`cosign tree <target>/<repository>:<tag>`).
2. **Source auth** (ACR, ECR, GAR). Mirror a repository of the cloud
   registry itself, with `sourceCredentials` set to the workload identity.
3. **Prune.** Create the mirror with `tags.prune: true`. Push a newer tag to
   the source and sync again. Expect `pruned 1` in the `Synced` message and
   the old tag gone. If the registry refuses, copy the message into the table.
4. **Teardown.** Delete the mirror, the target and the test repository.

## ACR

Set up as in [install, Azure Container Registry](../install.md#azure-container-registry-with-workload-identity).
Needs AKS with the OIDC issuer enabled. Run steps 1 to 4.

## ECR

Set up as in [install, Amazon ECR](../install.md#amazon-ecr-with-irsa).
Needs EKS with an IAM OIDC provider. Run steps 1 to 4.

## GAR

Set up as in [install, Google Artifact Registry](../install.md#google-artifact-registry-with-workload-identity-federation).
Works from kind with `--jwk-json-path`, so no GKE cluster is needed. Run
steps 1 to 4.

## Quay

Create a robot account with write access to the repository and store its
docker config as the target's `credentialsSecretRef` Secret. Run steps 1, 3
and 4; there is no workload identity, so step 2 does not apply.
