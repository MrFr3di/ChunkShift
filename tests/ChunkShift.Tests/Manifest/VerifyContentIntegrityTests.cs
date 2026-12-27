using ChunkShift.Chunking;
using ChunkShift.Hashing;
using ChunkShift.Manifest;
using ChunkShift.Primitives;

namespace ChunkShift.Tests.Manifest;

public sealed class VerifyContentIntegrityTests : IDisposable
{
    private const string FixtureDirectory = "Fixtures/CsmV1";
    private readonly string _tempDirectory;

    public VerifyContentIntegrityTests()
    {
        _tempDirectory = Path.Combine(
            Path.GetTempPath(),
            "chunkshift-verify-integrity-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDirectory);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDirectory))
            {
                Directory.Delete(_tempDirectory, recursive: true);
            }
        }
        catch (IOException)
        {
        }
    }

    [Theory]
    [InlineData(0, "blake3")]
    [InlineData(1, "blake3")]
    [InlineData(16 * 1024 - 1, "blake3")]
    [InlineData(512 * 1024 + 37, "blake3")]
    [InlineData(0, "sha256")]
    [InlineData(1, "sha256")]
    [InlineData(512 * 1024 + 37, "sha256")]
    public async Task ValidContent_MemoryAndNonSeekable_MatchesVerifyAsyncWithBoundariesFalse(
        int length,
        string suiteName)
    {
        HashSuiteId suite = suiteName == "sha256"
            ? HashSuiteIds.Sha256V1
            : HashSuiteIds.Blake3256V1;
        byte[] content = CreateBytes(length, 0xC0FE_0100u + (uint)length);
        byte[] manifest = await CreateManifestAsync(content, suite);

        ManifestVerificationResult full = await ChunkManifest.VerifyAsync(
            new MemoryStream(content, writable: false),
            new MemoryStream(manifest, writable: false));
        Assert.True(full.IsValid);
        Assert.True(full.ContentBoundariesVerified);

        ManifestVerificationResult mem = await ChunkManifest.VerifyContentIntegrityAsync(
            new MemoryStream(content, writable: false),
            new MemoryStream(manifest, writable: false));
        Assert.True(mem.IsValid);
        Assert.False(mem.ContentBoundariesVerified);
        Assert.Equal(full.Manifest.ManifestId, mem.Manifest.ManifestId);
        Assert.Equal(full.Manifest.FileDigest, mem.Manifest.FileDigest);

        // Non-seekable 1-byte and alternating short reads on both content and manifest.
        using var nsContent = new ShortReadStream(content, [1, 7, 4096, 13], seekable: false);
        using var nsManifest = new ShortReadStream(manifest, [1, 3, 257], seekable: false);
        ManifestVerificationResult nonSeek = await ChunkManifest.VerifyContentIntegrityAsync(
            nsContent,
            nsManifest);
        Assert.True(nonSeek.IsValid);
        Assert.False(nonSeek.ContentBoundariesVerified);
        Assert.False(nsContent.Disposed);
        Assert.False(nsManifest.Disposed);
    }

    [Theory]
    [InlineData("blake3", false)]
    [InlineData("blake3", true)]
    [InlineData("sha256", false)]
    public async Task ValidAndMutatedLargeFile_ExercisesParallelFileStreamPath(
        string suiteName,
        bool asyncHandle)
    {
        HashSuiteId suite = suiteName == "sha256"
            ? HashSuiteIds.Sha256V1
            : HashSuiteIds.Blake3256V1;
        const int length = (5 << 20) + 12345; // > 4 MiB triggers parallel FileStream path
        byte[] content = CreateBytes(length, 0xABCD_0101u);
        byte[] manifest = await CreateManifestAsync(content, suite);
        string contentPath = WriteTemp("large.bin", content);

        FileOptions options = asyncHandle ? FileOptions.Asynchronous : FileOptions.None;
        using (var fs = new FileStream(contentPath, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, options))
        {
            ManifestVerificationResult result = await ChunkManifest.VerifyContentIntegrityAsync(
                fs,
                new MemoryStream(manifest, writable: false));
            Assert.True(result.IsValid);
            Assert.False(result.ContentBoundariesVerified);
            Assert.Equal(length, fs.Position);
        }

        // Non-zero starting Position in a prefixed file.
        const int prefix = 137;
        byte[] prefixed = new byte[prefix + length];
        prefixed.AsSpan(0, prefix).Fill(0xEE);
        content.CopyTo(prefixed, prefix);
        string prefixedPath = WriteTemp("prefixed.bin", prefixed);
        using (var fs = File.OpenRead(prefixedPath))
        {
            fs.Position = prefix;
            ManifestVerificationResult result = await ChunkManifest.VerifyContentIntegrityAsync(
                fs,
                new MemoryStream(manifest, writable: false));
            Assert.True(result.IsValid);
            Assert.False(result.ContentBoundariesVerified);
            Assert.Equal(prefix + length, fs.Position);
        }

        // Single-byte mutation near start, middle, and end.
        foreach (int pos in new[] { 0, length / 2, length - 1 })
        {
            byte[] mutated = (byte[])content.Clone();
            mutated[pos] ^= 0x01;
            string mutatedPath = WriteTemp($"mut-{pos}.bin", mutated);
            using var fs = File.OpenRead(mutatedPath);
            ManifestVerificationResult result = await ChunkManifest.VerifyContentIntegrityAsync(
                fs,
                new MemoryStream(manifest, writable: false));
            Assert.Equal(ManifestVerificationFailure.Content, result.Failures);
            Assert.False(result.ContentBoundariesVerified);
        }

        // Truncated and extended files.
        string truncPath = WriteTemp("trunc.bin", content.AsSpan(0, length - 1).ToArray());
        using (var fs = File.OpenRead(truncPath))
        {
            ManifestVerificationResult result = await ChunkManifest.VerifyContentIntegrityAsync(
                fs,
                new MemoryStream(manifest, writable: false));
            Assert.Equal(ManifestVerificationFailure.Content, result.Failures);
            Assert.False(result.ContentBoundariesVerified);
        }

        byte[] extended = [.. content, 0x42];
        string extPath = WriteTemp("ext.bin", extended);
        using (var fs = File.OpenRead(extPath))
        {
            ManifestVerificationResult result = await ChunkManifest.VerifyContentIntegrityAsync(
                fs,
                new MemoryStream(manifest, writable: false));
            Assert.Equal(ManifestVerificationFailure.Content, result.Failures);
            Assert.False(result.ContentBoundariesVerified);
        }
    }

    [Fact]
    public async Task LargeFile_DamagedManifest_FallsBackToCdcWithBoundariesTrue()
    {
        const int length = (5 << 20) + 123;
        byte[] content = CreateBytes(length, 0xDEAD_0102u);
        byte[] manifest = await CreateManifestAsync(content, HashSuiteIds.Blake3256V1);

        // Corrupt stored ManifestId and repair FileDigest so only ManifestId fails.
        int cend = CsmBytes.FindSection(manifest, CsmFormat.ChunkEnd);
        manifest[CsmBytes.PayloadOffset(cend) + 16] ^= 0x01;
        CsmBytes.RewritePhysicalDigest(manifest);

        string path = WriteTemp("fallback-large.bin", content);
        using var fs = File.OpenRead(path);
        ManifestVerificationResult result = await ChunkManifest.VerifyContentIntegrityAsync(
            fs,
            new MemoryStream(manifest, writable: false));

        Assert.Equal(ManifestVerificationFailure.ManifestId, result.Failures);
        Assert.True(result.ContentBoundariesVerified);
    }

    [Fact]
    public async Task DamagedManifest_SeekableAndNonSeekable_MatchesVerifyAsync()
    {
        byte[] content = CreateBytes(400_000, 0x5555_0103u);
        byte[] baseManifest = await CreateManifestAsync(content, HashSuiteIds.Blake3256V1);

        // 1. Bad CBLK CRC.
        byte[] badCrc = (byte[])baseManifest.Clone();
        int cblk = CsmBytes.FindSection(badCrc, CsmFormat.ChunkBlock);
        badCrc[cblk + CsmBytes.GetSectionRecordLength(badCrc, cblk) - sizeof(uint)] ^= 0x01;
        CsmBytes.RewritePhysicalDigest(badCrc);

        // 2. Bad stored ManifestId.
        byte[] badMid = (byte[])baseManifest.Clone();
        int cend = CsmBytes.FindSection(badMid, CsmFormat.ChunkEnd);
        badMid[CsmBytes.PayloadOffset(cend) + 16] ^= 0x01;
        CsmBytes.RewritePhysicalDigest(badMid);

        // 3. Bad FileDigest.
        byte[] badDigest = (byte[])baseManifest.Clone();
        badDigest[badDigest.Length - CsmFormat.TrailerSize + 24] ^= 0x01;

        // 4. Bad CBLK ChunkId (with repaired CRC & FileDigest).
        byte[] badChunkId = (byte[])baseManifest.Clone();
        int cblk2 = CsmBytes.FindSection(badChunkId, CsmFormat.ChunkBlock);
        badChunkId[CsmBytes.PayloadOffset(cblk2) + CsmFormat.CblkPrefixSize + 1] ^= 0x01;
        int cblk2CrcOffset = cblk2 + CsmBytes.GetSectionRecordLength(badChunkId, cblk2) - sizeof(uint);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(
            badChunkId.AsSpan(cblk2CrcOffset, sizeof(uint)),
            Crc32C.Compute(badChunkId.AsSpan(cblk2, cblk2CrcOffset - cblk2)));
        CsmBytes.RewritePhysicalDigest(badChunkId);

        foreach (byte[] manifest in new[] { badCrc, badMid, badDigest, badChunkId })
        {
            ManifestVerificationResult full = await ChunkManifest.VerifyAsync(
                new MemoryStream(content, writable: false),
                new MemoryStream(manifest, writable: false));

            ManifestVerificationResult integrity = await ChunkManifest.VerifyContentIntegrityAsync(
                new MemoryStream(content, writable: false),
                new MemoryStream(manifest, writable: false));

            Assert.Equal(full.Failures, integrity.Failures);
            Assert.True(integrity.ContentBoundariesVerified);
        }

        // Non-seekable valid content with bad stored ManifestId: reports ManifestId without Content.
        using var nsContent = new ShortReadStream(content, [64 * 1024], seekable: false);
        ManifestVerificationResult nsMid = await ChunkManifest.VerifyContentIntegrityAsync(
            nsContent,
            new MemoryStream(badMid, writable: false));
        Assert.Equal(ManifestVerificationFailure.ManifestId, nsMid.Failures);
        Assert.False(nsMid.ContentBoundariesVerified);

        // Non-seekable valid content with bad FileDigest: reports FileDigest without Content.
        using var nsContent2 = new ShortReadStream(content, [64 * 1024], seekable: false);
        ManifestVerificationResult nsDigest = await ChunkManifest.VerifyContentIntegrityAsync(
            nsContent2,
            new MemoryStream(badDigest, writable: false));
        Assert.Equal(ManifestVerificationFailure.FileDigest, nsDigest.Failures);
        Assert.False(nsDigest.ContentBoundariesVerified);

        // Non-seekable content with bad CBLK CRC: reports BlockCrc without falsely reporting Content.
        using var nsContent3 = new ShortReadStream(content, [64 * 1024], seekable: false);
        ManifestVerificationResult nsCrc = await ChunkManifest.VerifyContentIntegrityAsync(
            nsContent3,
            new MemoryStream(badCrc, writable: false));
        Assert.Equal(ManifestVerificationFailure.BlockCrc, nsCrc.Failures);
    }

    [Fact]
    public async Task ConsistentNonProfileManifest_AcceptedOnlyByIntegrityOnly()
    {
        byte[] content = CreateBytes(1 << 20, 0xD1D1_0104u);
        byte[] fixedManifest = await CreateFixedSliceManifestAsync(content, HashSuiteIds.Blake3256V1, 64 * 1024);

        ManifestVerificationResult full = await ChunkManifest.VerifyAsync(
            new MemoryStream(content, writable: false),
            new MemoryStream(fixedManifest, writable: false));
        Assert.Equal(ManifestVerificationFailure.Content, full.Failures);
        Assert.True(full.ContentBoundariesVerified);

        ManifestVerificationResult integrity = await ChunkManifest.VerifyContentIntegrityAsync(
            new MemoryStream(content, writable: false),
            new MemoryStream(fixedManifest, writable: false));
        Assert.True(integrity.IsValid);
        Assert.False(integrity.ContentBoundariesVerified);

        // Any content mutation still fails integrity-only verification.
        byte[] tampered = (byte[])content.Clone();
        tampered[12345] ^= 0x01;
        ManifestVerificationResult integrityTampered = await ChunkManifest.VerifyContentIntegrityAsync(
            new MemoryStream(tampered, writable: false),
            new MemoryStream(fixedManifest, writable: false));
        Assert.Equal(ManifestVerificationFailure.Content, integrityTampered.Failures);
        Assert.False(integrityTampered.ContentBoundariesVerified);
    }

    [Fact]
    public async Task SingleRecordLargerThanRangeBytes_UsesIncrementalHashing()
    {
        // A valid CSM with one 5 MiB record (> 4 MiB RangeBytes).
        const int length = 5 << 20;
        byte[] content = CreateBytes(length, 0x9999_0105u);
        byte[] manifest = await CreateFixedSliceManifestAsync(content, HashSuiteIds.Blake3256V1, length);

        // Sequential path (MemoryStream).
        ManifestVerificationResult memOk = await ChunkManifest.VerifyContentIntegrityAsync(
            new MemoryStream(content, writable: false),
            new MemoryStream(manifest, writable: false));
        Assert.True(memOk.IsValid);
        Assert.False(memOk.ContentBoundariesVerified);

        // Parallel FileStream path (> 4 MiB).
        string path = WriteTemp("single-5m.bin", content);
        using (var fs = File.OpenRead(path))
        {
            ManifestVerificationResult fileOk = await ChunkManifest.VerifyContentIntegrityAsync(
                fs,
                new MemoryStream(manifest, writable: false));
            Assert.True(fileOk.IsValid);
            Assert.False(fileOk.ContentBoundariesVerified);
        }

        // Mutated byte near the end of the 5 MiB record fails.
        byte[] bad = (byte[])content.Clone();
        bad[length - 10] ^= 0x80;
        string badPath = WriteTemp("single-5m-bad.bin", bad);
        using (var fs = File.OpenRead(badPath))
        {
            ManifestVerificationResult fileBad = await ChunkManifest.VerifyContentIntegrityAsync(
                fs,
                new MemoryStream(manifest, writable: false));
            Assert.Equal(ManifestVerificationFailure.Content, fileBad.Failures);
        }
    }

    [Fact]
    public async Task AllCommittedCsmVectors_MatchVerifyAsyncOutcomeAndFlags()
    {
        string fixtureDir = Path.Combine(AppContext.BaseDirectory, FixtureDirectory);
        string[] vectors = [.. Directory.GetFiles(fixtureDir, "*.csm").Order(StringComparer.Ordinal)];
        Assert.NotEmpty(vectors);

        byte[] random = CreateBytes(4096, 0xC0FE_0401u);

        foreach (string vector in vectors)
        {
            byte[] manifest = await File.ReadAllBytesAsync(vector);
            foreach (byte[] content in new[] { Array.Empty<byte>(), random })
            {
                (string fullOutcome, ManifestVerificationFailure fullFlags) = await CaptureAsync(
                    () => ChunkManifest.VerifyAsync(
                        new MemoryStream(content, writable: false),
                        new MemoryStream(manifest, writable: false)));
                (string intOutcome, ManifestVerificationFailure intFlags) = await CaptureAsync(
                    () => ChunkManifest.VerifyContentIntegrityAsync(
                        new MemoryStream(content, writable: false),
                        new MemoryStream(manifest, writable: false)));

                Assert.Equal(fullOutcome, intOutcome);
                Assert.Equal(fullFlags, intFlags);
            }
        }
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1024 * 1024)]
    public async Task InvalidStreamReadCount_ThrowsInvalidOperationException(int badCount)
    {
        byte[] content = CreateBytes(128 * 1024, 0x7777_0106u);
        byte[] manifest = await CreateManifestAsync(content, HashSuiteIds.Blake3256V1);
        using var badStream = new BadCountStream(badCount);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ChunkManifest.VerifyContentIntegrityAsync(
                badStream,
                new MemoryStream(manifest, writable: false)));
    }

    [Fact]
    public async Task Cancellation_PreCancelledAndMidRead_PropagatesWithoutDisposing()
    {
        byte[] content = CreateBytes(256 * 1024, 0x4444_0107u);
        byte[] manifest = await CreateManifestAsync(content, HashSuiteIds.Blake3256V1);

        using (var cts = new CancellationTokenSource())
        {
            cts.Cancel();
            using var contentStream = new ShortReadStream(content, [1024], seekable: false);
            using var manifestStream = new ShortReadStream(manifest, [64], seekable: false);

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                ChunkManifest.VerifyContentIntegrityAsync(contentStream, manifestStream, cts.Token));
            Assert.False(contentStream.Disposed);
            Assert.False(manifestStream.Disposed);
        }

        using (var cts = new CancellationTokenSource())
        {
            using var contentStream = new ShortReadStream(content, [1024], seekable: false, cancelOnRead: 1, cts: cts);
            using var manifestStream = new MemoryStream(manifest, writable: false);

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                ChunkManifest.VerifyContentIntegrityAsync(contentStream, manifestStream, cts.Token));
            Assert.False(contentStream.Disposed);
        }
    }

    [Fact]
    public async Task ManifestOnlyAndReader_ReportContentBoundariesVerifiedFalse()
    {
        byte[] content = CreateBytes(128 * 1024, 0x2222_0108u);
        byte[] manifest = await CreateManifestAsync(content, HashSuiteIds.Blake3256V1);

        ManifestVerificationResult manifestOnly = await ChunkManifest.VerifyManifestAsync(
            new MemoryStream(manifest, writable: false));
        Assert.True(manifestOnly.IsValid);
        Assert.False(manifestOnly.ContentBoundariesVerified);

        await using ManifestReader reader = await ManifestReader.OpenAsync(
            new MemoryStream(manifest, writable: false));
        var buffer = new ChunkInfo[64];
        while (await reader.ReadAsync(buffer) != 0)
        {
        }

        Assert.True(reader.VerificationResult!.IsValid);
        Assert.False(reader.VerificationResult.ContentBoundariesVerified);
    }

    private string WriteTemp(string name, byte[] bytes)
    {
        string path = Path.Combine(_tempDirectory, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private static async Task<(string Outcome, ManifestVerificationFailure Flags)> CaptureAsync(
        Func<Task<ManifestVerificationResult>> action)
    {
        try
        {
            ManifestVerificationResult result = await action();
            return ("result", result.Failures);
        }
        catch (InvalidDataException)
        {
            return ("invalid-data", ManifestVerificationFailure.None);
        }
        catch (NotSupportedException)
        {
            return ("not-supported", ManifestVerificationFailure.None);
        }
    }

    private static async Task<byte[]> CreateManifestAsync(byte[] content, HashSuiteId suite)
    {
        using var destination = new MemoryStream();
        _ = await ChunkManifest.CreateAsync(
            new MemoryStream(content, writable: false),
            destination,
            new ManifestCreationOptions { HashSuite = suite });
        return destination.ToArray();
    }

    private static async Task<byte[]> CreateFixedSliceManifestAsync(
        byte[] content,
        HashSuiteId suite,
        int recordBytes)
    {
        ChunkScanConfiguration.ProfileRegistration registration =
            ChunkScanConfiguration.ResolveProfileRegistration(requested: null);
        using var destination = new MemoryStream();

        using (CsmEncoderSession encoder = await CsmEncoderSession.CreateAsync(
            destination,
            suite,
            registration.Id,
            registration.Fingerprint,
            includeBlockIndex: false,
            CancellationToken.None))
        {
            for (int offset = 0; offset < content.Length; offset += recordBytes)
            {
                int length = Math.Min(recordBytes, content.Length - offset);
                await encoder.AppendAsync(
                    new ChunkId(HashSuiteHasher.Hash(suite, content.AsSpan(offset, length))),
                    (uint)length,
                    CancellationToken.None);
            }

            _ = await encoder.CompleteAsync(CancellationToken.None);
        }

        return destination.ToArray();
    }

    private static byte[] CreateBytes(int length, uint seed)
    {
        byte[] bytes = new byte[length];
        uint state = seed == 0 ? 1u : seed;
        for (int i = 0; i < bytes.Length; i++)
        {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            bytes[i] = (byte)state;
        }
        return bytes;
    }

    private sealed class ShortReadStream(
        byte[] data,
        int[] schedule,
        bool seekable,
        int cancelOnRead = -1,
        CancellationTokenSource? cts = null) : Stream
    {
        private int _position;
        private int _calls;

        public bool Disposed { get; private set; }
        public override bool CanRead => true;
        public override bool CanSeek => seekable;
        public override bool CanWrite => false;
        public override long Length => seekable ? data.Length : throw new NotSupportedException();
        public override long Position
        {
            get => seekable ? _position : throw new NotSupportedException();
            set => _position = seekable ? checked((int)value) : throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadCore(buffer.AsSpan(offset, count));

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(ReadCore(buffer.Span));
        }

        private int ReadCore(Span<byte> destination)
        {
            _calls++;
            if (cancelOnRead > 0 && _calls == cancelOnRead)
            {
                cts!.Cancel();
            }
            if (destination.IsEmpty || _position == data.Length)
            {
                return 0;
            }
            int limit = schedule[(_calls - 1) % schedule.Length];
            int count = Math.Min(Math.Min(limit, destination.Length), data.Length - _position);
            data.AsSpan(_position, count).CopyTo(destination);
            _position += count;
            return count;
        }

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }

        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class BadCountStream(int returnCount) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => returnCount;
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(returnCount);
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
