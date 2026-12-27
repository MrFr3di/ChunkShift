namespace ChunkShift;

/// <summary>
/// Reports CSM verification without turning integrity mismatches into exceptions.
/// </summary>
public sealed class ManifestVerificationResult
{
    internal ManifestVerificationResult(
        ManifestInfo manifest,
        ManifestVerificationFailure failures,
        bool contentBoundariesVerified = false)
    {
        Manifest = manifest;
        Failures = failures;
        ContentBoundariesVerified = contentBoundariesVerified;
    }

    /// <summary>Gets the parsed manifest information.</summary>
    public ManifestInfo Manifest { get; }

    /// <summary>Gets all detected integrity mismatches.</summary>
    public ManifestVerificationFailure Failures { get; }

    /// <summary>
    /// Gets whether the supplied content was re-chunked with the manifest's
    /// chunking profile to verify boundary conformance.
    /// </summary>
    /// <remarks>
    /// This is <see langword="false"/> for manifest-only verification, for
    /// <see cref="ChunkManifest.VerifyContentIntegrityAsync"/> when content was
    /// verified directly against the manifest's recorded chunk lengths, and
    /// when <see cref="ManifestVerificationFailure.ProfileSemantics"/> prevented
    /// reading the content.
    /// </remarks>
    public bool ContentBoundariesVerified { get; }

    /// <summary>Gets whether no integrity mismatch was detected.</summary>
    public bool IsValid => Failures == ManifestVerificationFailure.None;
}
