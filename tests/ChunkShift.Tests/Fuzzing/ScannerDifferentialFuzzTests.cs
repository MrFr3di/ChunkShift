using ChunkShift.Chunking;
using ChunkShift.Hashing;
using ChunkShift.Primitives;

namespace ChunkShift.Tests.Fuzzing;

/// <summary>
/// Deterministic property-based differential fuzzing for the ChunkScanner contract.
/// Covers round-trip, contiguity, bounds, ChunkId integrity, segmentation invariance,
/// boundary mutations, periodic/low-entropy inputs, callback ordering, borrowed-memory
/// stability, cancellation, fault injection, and caller stream ownership.
/// Supports env-driven expansion via CHUNKSHIFT_FUZZ_SEEDS and
/// CHUNKSHIFT_SCANNER_FUZZ_ITERATIONS.
/// </summary>
public sealed class ScannerDifferentialFuzzTests
{
    private const int Minimum = 16 * 1024;
    private const int Target = 64 * 1024;
    private const int Maximum = 256 * 1024;

    private static readonly ChunkingKernelProfile StableProfile =
        ChunkingKernelProfile.FastCdcGear(FastCdcProfile.CreateStable64K());

    private static readonly HashSuiteId[] Suites =
    [
        HashSuiteIds.Blake3256V1,
        HashSuiteIds.Sha256V1,
    ];

    private static int[] ReadSeeds()
    {
        string? raw = Environment.GetEnvironmentVariable("CHUNKSHIFT_FUZZ_SEEDS");
        if (string.IsNullOrWhiteSpace(raw))
        {
            return [20261227, 20261228];
        }

        string[] parts = raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        int[] seeds = new int[parts.Length];
        for (int i = 0; i < parts.Length; i++)
        {
            seeds[i] = int.Parse(parts[i], System.Globalization.CultureInfo.InvariantCulture);
        }

        return seeds;
    }

    private static int ReadIterations(int defaultCount)
    {
        string? raw = Environment.GetEnvironmentVariable("CHUNKSHIFT_SCANNER_FUZZ_ITERATIONS");
        if (string.IsNullOrWhiteSpace(raw))
        {
            return defaultCount;
        }

        int value = int.Parse(raw, System.Globalization.CultureInfo.InvariantCulture);
        return Math.Max(1, value);
    }

    [Fact]
    public async Task SeededRandomAndBoundaryLengths_MatchReferenceAcrossSchedules()
    {
        int[] seeds = ReadSeeds();
        int iterations = ReadIterations(defaultCount: 24);

        // Include exact boundary-adjacent lengths in addition to seeded random streams.
        int[] fixedLengths =
        [
            0, 1, 2,
            Minimum - 1, Minimum, Minimum + 1,
            Target - 1, Target, Target + 1,
            Maximum - 1, Maximum, Maximum + 1,
            2 * Maximum, 2 * Maximum + 1,
        ];

        foreach (int seed in seeds)
        {
            var rng = new XorShift64(unchecked((ulong)(uint)seed ^ 0xF022_0001_2026UL));
            foreach (int length in fixedLengths)
            {
                byte[] input = rng.NextBytes(length);
                HashSuiteId suite = Suites[rng.NextInt(Suites.Length)];
                await VerifyAllPropertiesAsync(input, suite, rng, includeNonZeroPosition: length > 0);
            }

            for (int i = 0; i < iterations; i++)
            {
                // Span from tiny inputs up to multi-chunk (> 2.5x Max).
                int length = rng.NextInt(5) switch
                {
                    0 => rng.NextInt(1024),
                    1 => Minimum - 16 + rng.NextInt(64),
                    2 => Target - 32 + rng.NextInt(128),
                    3 => Maximum - 64 + rng.NextInt(256),
                    _ => Maximum + rng.NextInt(Maximum * 2),
                };
                byte[] input = rng.NextBytes(length);
                HashSuiteId suite = Suites[i % Suites.Length];
                await VerifyAllPropertiesAsync(input, suite, rng, includeNonZeroPosition: i % 3 == 0 && length > 0);
            }
        }
    }

    [Fact]
    public async Task BoundaryFocusedMutations_MatchReferenceAcrossSchedules()
    {
        int[] seeds = ReadSeeds();
        int baseCount = Math.Max(2, ReadIterations(defaultCount: 6) / 4);
        if (baseCount > 12)
        {
            baseCount = 12;
        }

        foreach (int seed in seeds)
        {
            var rng = new XorShift64(unchecked((ulong)(uint)seed ^ 0xB0AD_CAFE_001UL));
            for (int b = 0; b < baseCount; b++)
            {
                int length = Maximum + rng.NextInt(Maximum * 2);
                byte[] baseInput = rng.NextBytes(length);
                ChunkKernelChunk[] baseCuts = ChunkingReference.Chunk(baseInput, StableProfile, HashSuiteIds.Blake3256V1);
                if (baseCuts.Length < 2)
                {
                    continue;
                }

                // Pick a real discovered cut and mutate/insert/delete at cut-1, cut, and cut+1.
                int cutIndex = rng.NextInt(baseCuts.Length - 1);
                int cut = checked((int)baseCuts[cutIndex].Offset + baseCuts[cutIndex].Length);
                foreach (int delta in new[] { -1, 0, 1 })
                {
                    int pos = Math.Clamp(cut + delta, 0, baseInput.Length - 1);
                    foreach (int op in new[] { 0, 1, 2 })
                    {
                        byte[] mutated = ApplyEdit(baseInput, pos, op, (byte)rng.NextInt(256));
                        HashSuiteId suite = Suites[(b + op) % Suites.Length];
                        ChunkKernelChunk[] reference = ChunkingReference.Chunk(mutated, StableProfile, suite);
                        int[] schedule = BuildRandomSchedule(rng);
                        await ScanAndAssertEquivalentAsync(mutated, suite, reference, new ScheduledStream(mutated, schedule, seekable: false));
                    }
                }
            }
        }
    }

    [Fact]
    public async Task PeriodicAndLowEntropyAdversarialMatrix_MatchesReference()
    {
        int[] lengths = [0, 1, Minimum - 1, Minimum, Target, Maximum - 1, Maximum, Maximum + 1, 2 * Maximum + 33];
        int[] periods = [1, 2, 3, 7, 13, 31, 64];

        var rng = new XorShift64(0xAD7E_5A10_F022_0002UL);
        foreach (int length in lengths)
        {
            byte[] zeros = new byte[length];
            byte[] ones = new byte[length];
            Array.Fill(ones, (byte)0xFF);

            await VerifyAcrossCanonicalSchedulesAsync(zeros, HashSuiteIds.Blake3256V1, rng);
            await VerifyAcrossCanonicalSchedulesAsync(ones, HashSuiteIds.Sha256V1, rng);
        }

        // Short repeated periods.
        int periodLength = 2 * Maximum + 19;
        foreach (int period in periods)
        {
            byte[] data = new byte[periodLength];
            for (int i = 0; i < data.Length; i++)
            {
                data[i] = (byte)((i % period) * 17 + 3);
            }

            HashSuiteId suite = Suites[period % Suites.Length];
            await VerifyAcrossCanonicalSchedulesAsync(data, suite, rng);
        }

        // Alternating entropy bands and long low-entropy spans embedded inside random data.
        byte[] banded = new byte[3 * Maximum + 77];
        for (int offset = 0; offset < banded.Length; offset += 24 * 1024)
        {
            int sliceLen = Math.Min(24 * 1024, banded.Length - offset);
            if (((offset / (24 * 1024)) & 1) == 0)
            {
                rng.Fill(banded.AsSpan(offset, sliceLen));
            }
            else
            {
                banded.AsSpan(offset, sliceLen).Fill((byte)((offset >> 12) & 0xFF));
            }
        }
        await VerifyAcrossCanonicalSchedulesAsync(banded, HashSuiteIds.Blake3256V1, rng);

        byte[] embeddedLowEntropy = rng.NextBytes(3 * Maximum + 55);
        embeddedLowEntropy.AsSpan(Target, Maximum + 123).Fill(0x42);
        await VerifyAcrossCanonicalSchedulesAsync(embeddedLowEntropy, HashSuiteIds.Sha256V1, rng);
    }

    [Fact]
    public async Task AsyncYieldHandler_IsOrderedNonConcurrentAndPreservesBorrowedMemory()
    {
        var rng = new XorShift64(0x7878_ABCD_001UL);
        byte[] input = rng.NextBytes(3 * Maximum + 111);
        ChunkKernelChunk[] reference = ChunkingReference.Chunk(input, StableProfile, HashSuiteIds.Blake3256V1);
        using var stream = new ScheduledStream(input, [13, 4096, 65537, 1, 173], seekable: false);

        int activeCallbacks = 0;
        long nextIndex = 0;
        long nextOffset = 0;
        using var rebuilt = new MemoryStream(input.Length);

        await ChunkScanner.ScanAsync(
            stream,
            async (chunk, content, _) =>
            {
                Assert.Equal(1, Interlocked.Increment(ref activeCallbacks));
                byte[] snapshot = content.ToArray();
                try
                {
                    await Task.Yield();
                    // Borrowed memory must remain identical throughout the incomplete ValueTask.
                    Assert.True(content.Span.SequenceEqual(snapshot), "Borrowed buffer mutated while callback was still active.");
                    Assert.Equal(nextIndex, chunk.Index);
                    Assert.Equal(nextOffset, chunk.Offset);
                    Assert.Equal(reference[nextIndex].Length, chunk.Length);
                    Assert.Equal(reference[nextIndex].Id, chunk.Id);

                    rebuilt.Write(content.Span);
                    nextOffset += chunk.Length;
                    nextIndex++;
                }
                finally
                {
                    Assert.Equal(0, Interlocked.Decrement(ref activeCallbacks));
                }
            },
            new ChunkScanOptions { HashSuite = HashSuiteIds.Blake3256V1 });

        Assert.Equal(reference.Length, nextIndex);
        Assert.Equal(input.LongLength, nextOffset);
        Assert.Equal(input, rebuilt.ToArray());
    }

    [Fact]
    public async Task CancellationAndFaultInjection_ObeyTerminalAndOwnershipContracts()
    {
        var rng = new XorShift64(0x9999_C0DE_001UL);
        byte[] input = rng.NextBytes(3 * Maximum + 512);
        ChunkKernelChunk[] reference = ChunkingReference.Chunk(input, StableProfile, HashSuiteIds.Blake3256V1);
        Assert.True(reference.Length >= 3);

        // 1. Cancelled before first read: zero reads, zero callbacks, not disposed.
        using (var cts = new CancellationTokenSource())
        {
            cts.Cancel();
            using var stream = new ScheduledStream(input, [64 * 1024], seekable: false);
            int calls = 0;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                ChunkScanner.ScanAsync(stream, (_, _, _) => { calls++; return ValueTask.CompletedTask; }, cancellationToken: cts.Token));
            Assert.Equal(0, calls);
            Assert.Equal(0, stream.ReadCalls);
            Assert.False(stream.Disposed);
        }

        // 2. Cancelled after N source reads.
        foreach (int cancelAfterRead in new[] { 1, 3, 6 })
        {
            using var cts = new CancellationTokenSource();
            using var stream = new ScheduledStream(input, [32 * 1024], seekable: false, cancelOnRead: cancelAfterRead, cts: cts);
            int calls = 0;
            bool cancelledObservedInHandler = false;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                ChunkScanner.ScanAsync(
                    stream,
                    (_, _, ct) =>
                    {
                        Assert.False(cancelledObservedInHandler, "Callback started after cancellation was observed.");
                        calls++;
                        if (ct.IsCancellationRequested)
                        {
                            cancelledObservedInHandler = true;
                        }
                        return ValueTask.CompletedTask;
                    },
                    cancellationToken: cts.Token));
            Assert.False(stream.Disposed);
        }

        // 3. Cancelled during Nth handler (does not preempt running handler, no subsequent callback).
        foreach (int cancelAtChunk in new[] { 0, 1 })
        {
            using var cts = new CancellationTokenSource();
            using var stream = new ScheduledStream(input, [64 * 1024], seekable: false);
            int calls = 0;
            bool completedActiveHandler = false;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                ChunkScanner.ScanAsync(
                    stream,
                    async (chunk, _, _) =>
                    {
                        int current = calls++;
                        if (current == cancelAtChunk)
                        {
                            cts.Cancel();
                            await Task.Yield();
                            completedActiveHandler = true;
                        }
                    },
                    cancellationToken: cts.Token));
            Assert.True(completedActiveHandler);
            Assert.Equal(cancelAtChunk + 1, calls);
            Assert.False(stream.Disposed);
        }

        // 4. Source read exception propagates without disposing source.
        {
            var expected = new IOException("injected read failure");
            using var stream = new ScheduledStream(input, [32 * 1024], seekable: false, failOnRead: 2, readException: expected);
            IOException thrown = await Assert.ThrowsAsync<IOException>(() =>
                ChunkScanner.ScanAsync(stream, (_, _, _) => ValueTask.CompletedTask));
            Assert.Same(expected, thrown);
            Assert.False(stream.Disposed);
        }

        // 5. Handler exception propagates without starting further callbacks or disposing source.
        {
            var expected = new InvalidOperationException("injected handler failure");
            using var stream = new ScheduledStream(input, [64 * 1024], seekable: false);
            int calls = 0;
            InvalidOperationException thrown = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                ChunkScanner.ScanAsync(
                    stream,
                    (chunk, _, _) =>
                    {
                        calls++;
                        if (chunk.Index == 1)
                        {
                            throw expected;
                        }
                        return ValueTask.CompletedTask;
                    }));
            Assert.Same(expected, thrown);
            Assert.Equal(2, calls);
            Assert.False(stream.Disposed);
        }
    }

    private static async Task VerifyAllPropertiesAsync(
        byte[] input,
        HashSuiteId suite,
        XorShift64 rng,
        bool includeNonZeroPosition)
    {
        ChunkKernelChunk[] reference = ChunkingReference.Chunk(input, StableProfile, suite);

        // MemoryStream (seekable, position 0).
        using (var ms = new MemoryStream(input, writable: false))
        {
            await ScanAndAssertEquivalentAsync(input, suite, reference, ms);
        }

        // Alternating tiny/large reads (non-seekable).
        using (var alt = new ScheduledStream(input, [1, 131072, 3, 65536, 7], seekable: false))
        {
            await ScanAndAssertEquivalentAsync(input, suite, reference, alt);
        }

        // Seeded random short reads (non-seekable).
        using (var random = new ScheduledStream(input, BuildRandomSchedule(rng), seekable: false))
        {
            await ScanAndAssertEquivalentAsync(input, suite, reference, random);
        }

        // 1-byte reads on small/medium inputs to keep CI fast while guaranteeing full coverage.
        if (input.Length <= 4096 || rng.NextInt(10) == 0 && input.Length <= Target + 128)
        {
            using var oneByte = new ScheduledStream(input, [1], seekable: false);
            await ScanAndAssertEquivalentAsync(input, suite, reference, oneByte);
        }

        // Non-zero starting Position on seekable stream.
        if (includeNonZeroPosition)
        {
            int prefixLen = 1 + rng.NextInt(256);
            byte[] prefixed = new byte[prefixLen + input.Length];
            rng.Fill(prefixed.AsSpan(0, prefixLen));
            input.CopyTo(prefixed, prefixLen);
            using var ms = new MemoryStream(prefixed, writable: false);
            ms.Position = prefixLen;
            await ScanAndAssertEquivalentAsync(input, suite, reference, ms);
        }
    }

    private static async Task VerifyAcrossCanonicalSchedulesAsync(
        byte[] input,
        HashSuiteId suite,
        XorShift64 rng)
    {
        ChunkKernelChunk[] reference = ChunkingReference.Chunk(input, StableProfile, suite);
        using (var ms = new MemoryStream(input, writable: false))
        {
            await ScanAndAssertEquivalentAsync(input, suite, reference, ms);
        }
        using (var nonSeek = new ScheduledStream(input, [1, 64 * 1024, 3, Maximum - 1, 7], seekable: false))
        {
            await ScanAndAssertEquivalentAsync(input, suite, reference, nonSeek);
        }
        using (var random = new ScheduledStream(input, BuildRandomSchedule(rng), seekable: false))
        {
            await ScanAndAssertEquivalentAsync(input, suite, reference, random);
        }
    }

    private static async Task ScanAndAssertEquivalentAsync(
        byte[] input,
        HashSuiteId suite,
        ChunkKernelChunk[] reference,
        Stream stream)
    {
        using var rebuilt = new MemoryStream(input.Length);
        int index = 0;
        long nextOffset = 0;

        await ChunkScanner.ScanAsync(
            stream,
            (chunk, content, _) =>
            {
                Assert.True(index < reference.Length, "Unexpected extra chunk emitted.");
                Assert.Equal(index, chunk.Index);
                Assert.Equal(nextOffset, chunk.Offset);
                Assert.Equal(reference[index].Offset, chunk.Offset);
                Assert.Equal(reference[index].Length, chunk.Length);
                Assert.Equal(reference[index].Id, chunk.Id);
                Assert.Equal(chunk.Length, content.Length);
                Assert.InRange(chunk.Length, 1, Maximum);
                Assert.True(chunk.Length >= Minimum || chunk.Offset + chunk.Length == input.LongLength);
                Assert.Equal(new ChunkId(HashSuiteHasher.Hash(suite, content.Span)), chunk.Id);

                rebuilt.Write(content.Span);
                nextOffset += chunk.Length;
                index++;
                return ValueTask.CompletedTask;
            },
            new ChunkScanOptions { HashSuite = suite });

        Assert.Equal(reference.Length, index);
        Assert.Equal(input.LongLength, nextOffset);
        Assert.True(input.AsSpan().SequenceEqual(rebuilt.GetBuffer().AsSpan(0, (int)rebuilt.Length)));
    }

    private static int[] BuildRandomSchedule(XorShift64 rng)
    {
        int count = 4 + rng.NextInt(9);
        int[] schedule = new int[count];
        for (int i = 0; i < count; i++)
        {
            schedule[i] = rng.NextInt(4) switch
            {
                0 => 1 + rng.NextInt(32),
                1 => 33 + rng.NextInt(2048),
                2 => 2049 + rng.NextInt(65536),
                _ => 65537 + rng.NextInt(Maximum),
            };
        }
        return schedule;
    }

    private static byte[] ApplyEdit(byte[] source, int offset, int op, byte value)
    {
        if (op == 0)
        {
            byte[] copy = (byte[])source.Clone();
            copy[offset] ^= (byte)(value == 0 ? 0xA5 : value);
            return copy;
        }

        if (op == 1)
        {
            byte[] inserted = new byte[source.Length + 1];
            source.AsSpan(0, offset).CopyTo(inserted);
            inserted[offset] = value;
            source.AsSpan(offset).CopyTo(inserted.AsSpan(offset + 1));
            return inserted;
        }

        byte[] removed = new byte[source.Length - 1];
        source.AsSpan(0, offset).CopyTo(removed);
        source.AsSpan(offset + 1).CopyTo(removed.AsSpan(offset));
        return removed;
    }

    private struct XorShift64(ulong seed)
    {
        private ulong _state = seed == 0 ? 0x9E37_79B9_7F4A_7C15UL : seed;

        public ulong NextUInt64()
        {
            ulong x = _state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            _state = x;
            return x;
        }

        public int NextInt(int maxExclusive) => (int)(NextUInt64() % (ulong)maxExclusive);

        public byte[] NextBytes(int length)
        {
            byte[] data = new byte[length];
            Fill(data);
            return data;
        }

        public void Fill(Span<byte> destination)
        {
            int i = 0;
            while (i + 8 <= destination.Length)
            {
                BitConverter.TryWriteBytes(destination.Slice(i, 8), NextUInt64());
                i += 8;
            }
            if (i < destination.Length)
            {
                ulong tail = NextUInt64();
                while (i < destination.Length)
                {
                    destination[i++] = (byte)tail;
                    tail >>= 8;
                }
            }
        }
    }

    private sealed class ScheduledStream(
        byte[] data,
        int[] schedule,
        bool seekable,
        int cancelOnRead = -1,
        CancellationTokenSource? cts = null,
        int failOnRead = -1,
        Exception? readException = null) : Stream
    {
        private int _position;
        public int ReadCalls { get; private set; }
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

        public override ValueTask<int> ReadAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(ReadCore(buffer.Span));
        }

        private int ReadCore(Span<byte> destination)
        {
            ReadCalls++;
            if (failOnRead > 0 && ReadCalls == failOnRead)
            {
                throw readException!;
            }
            if (cancelOnRead > 0 && ReadCalls == cancelOnRead)
            {
                cts!.Cancel();
            }
            if (destination.IsEmpty || _position == data.Length)
            {
                return 0;
            }
            int budget = schedule[(ReadCalls - 1) % schedule.Length];
            int count = Math.Min(Math.Min(budget, destination.Length), data.Length - _position);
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
}
