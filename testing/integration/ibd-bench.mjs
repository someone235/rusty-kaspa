// Run with Node.js 22+ and a release build of kaspad.
//   node testing/integration/ibd-bench.mjs prepare /tmp/ibd-fixture --kaspad=target/release/kaspad
//   node testing/integration/ibd-bench.mjs run /tmp/ibd-fixture --kaspad=target/release/kaspad
//
// Prepare mines a single simnet chain with one coinbase per block. Run replays
// the same chain over loopback into fresh databases. The default 20,000-block
// fixture supports fast iteration with --seconds=N (default 60s in aggregate).
// For reporting, prepare a larger fixture with --blocks=N, sized so the
// baseline takes about 60s in one sync, then run with --trials=1 (or more).
// Reuse that fixture for the optimized receiver even if it finishes sooner.
// Source setup, peer connection, correctness checks and teardown are untimed.
// For a before/after comparison, prepare once and pass the same fixture and
// --source-kaspad=PATH to both runs, changing only the receiver's --kaspad.
// Each trial reports seconds from the daemon's IBD start through header
// completion and through full sync. The summary reports verified blocks/sec.
// This exercises header and body sync from genesis, before pruning begins.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as sleep } from 'node:timers/promises';
import { parseArgs } from 'node:util';

const { values, positionals: [command, directory, ...extra] } = parseArgs({
    allowPositionals: true,
    options: {
        kaspad: { type: 'string', default: 'target/release/kaspad' },
        'source-kaspad': { type: 'string' },
        blocks: { type: 'string', default: '20000' },
        seconds: { type: 'string' },
        trials: { type: 'string' },
    },
});
if (!['prepare', 'run'].includes(command) || !directory || extra.length) {
    throw Error('Usage: ibd-bench.mjs prepare|run FIXTURE [--kaspad=PATH] [--source-kaspad=PATH] [--blocks=20000] [--seconds=60 | --trials=N]');
}
const fixture = resolve(directory);
const blocks = Number(values.blocks);
const seconds = Number(values.seconds ?? '60');
const fixedTrials = values.trials === undefined ? undefined : Number(values.trials);
assert(Number.isSafeInteger(blocks) && blocks > 0 && Number.isFinite(seconds) && seconds > 0);
if (fixedTrials !== undefined) {
    assert(Number.isSafeInteger(fixedTrials) && fixedTrials > 0, '--trials must be a positive integer');
    assert(values.seconds === undefined, 'Choose either --seconds or --trials');
}
const manifestPath = join(fixture, 'ibd-fixture.json');
const sourceBinary = resolve(values['source-kaspad'] ?? values.kaspad);
const receiverBinary = resolve(values.kaspad);
const payAddress = 'kaspasim:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqekcujlt2';

async function freePort() {
    const server = createServer().listen(0, '127.0.0.1');
    await once(server, 'listening');
    const { port } = server.address();
    await new Promise(resolve => server.close(resolve));
    return port;
}

const children = new Set();
process.on('exit', () => {
    for (const child of children) child.kill('SIGINT');
});
for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => process.exit(1));

async function withNode(binary, appdir, operation) {
    const [p2pPort, rpcPort] = await Promise.all([freePort(), freePort()]);
    const child = spawn(binary, [
        '--simnet', '--nodnsseed', '--outpeers=0', '--disable-upnp', '--nogrpc', '--nologfiles',
        '--enable-unsynced-mining', '--unsaferpc', '--loglevel=info', `--appdir=${appdir}`,
        `--listen=127.0.0.1:${p2pPort}`, `--rpclisten-json=127.0.0.1:${rpcPort}`,
    ], { stdio: ['ignore', 'pipe', 'inherit'] });
    children.add(child);
    const exited = new Promise(resolve => child.once('close', resolve));
    let fault;
    child.once('error', error => { fault = error; });
    let lastLine;
    const timing = {};
    const lines = createInterface({ input: child.stdout });
    lines.on('line', line => {
        lastLine = line;
        if (line.includes('IBD started with peer')) {
            if (timing.start !== undefined) fault = Error('Expected a single uninterrupted IBD session');
            timing.start = performance.now();
        }
        const completed = line.match(/IBD: Processed (\d+) (block headers|blocks) \(100%\)$/);
        if (completed?.[2] === 'block headers') {
            timing.headerCount = Number(completed[1]);
            timing.headers = performance.now();
        } else if (completed?.[2] === 'blocks') {
            timing.bodyCount = Number(completed[1]);
        }
        if (/IBD with peer .* completed successfully/.test(line)) timing.end = performance.now();
        if (/IBD with peer .* completed with error/.test(line)) fault = Error(line);
    });
    function check() {
        if (fault) throw fault;
        if (child.exitCode !== null || child.signalCode !== null) throw Error(`kaspad stopped in ${appdir}: ${lastLine}`);
    }
    let socket;
    try {
        const deadline = performance.now() + 30_000;
        for (;;) {
            check();
            if (performance.now() > deadline) throw Error(`kaspad RPC startup timed out: ${lastLine}`);
            socket = new WebSocket(`ws://127.0.0.1:${rpcPort}`);
            try {
                await new Promise((resolve, reject) => {
                    socket.addEventListener('open', resolve, { once: true });
                    socket.addEventListener('error', reject, { once: true });
                });
                break;
            } catch {
                await sleep(100);
            }
        }
        let id = 0;
        async function rpc(method, params = {}) {
            check();
            const reply = once(socket, 'message', { signal: AbortSignal.timeout(30_000) });
            socket.send(JSON.stringify({ id: ++id, method, params }));
            const [{ data }] = await reply;
            const result = JSON.parse(data);
            assert.equal(result.id, id);
            if (result.error) throw Error(`${method}: ${JSON.stringify(result.error)}`);
            return result.params;
        }
        return await operation({ rpc, p2pPort, timing, check });
    } finally {
        socket?.close();
        if (child.exitCode === null && child.signalCode === null) child.kill('SIGINT');
        const forceExit = setTimeout(() => child.kill('SIGKILL'), 10_000);
        await exited;
        clearTimeout(forceExit);
        children.delete(child);
    }
}

if (command === 'prepare') {
    // Refuse to modify any existing directory, including an operator's simnet database.
    await mkdir(fixture);
    await withNode(sourceBinary, fixture, async ({ rpc }) => {
        const genesis = (await rpc('getSink')).sink;
        // Match simnet's 10 BPS cadence so the synthetic chain's difficulty
        // reflects its block timestamps, independently of fixture generation speed.
        const blockIntervalMs = 100;
        const firstTimestamp = Date.now() - (blocks - 1) * blockIntervalMs;
        for (let i = 0; i < blocks; i++) {
            const { block } = await rpc('getBlockTemplate', { payAddress, extraData: [] });
            block.header.timestamp = firstTimestamp + i * blockIntervalMs;
            const { report } = await rpc('submitBlock', { block, allowNonDaaBlocks: false });
            assert.equal(report.type, 'success', `Block ${i + 1}: ${JSON.stringify(report)}`);
            if ((i + 1) % 20_000 === 0) console.error(`Prepared ${i + 1} / ${blocks} blocks`);
        }
        const { sink, pruningPointHash } = await rpc('getBlockDagInfo');
        assert.equal(pruningPointHash, genesis, 'Fixture exceeded simnet pruning depth');
        const { blueScore } = await rpc('getSinkBlueScore');
        assert.equal(blueScore, blocks, 'Expected a single selected-parent chain');
        await writeFile(manifestPath, JSON.stringify({ genesis, sink, blocks }) + '\n');
        console.log(`Prepared ${blocks} blocks at ${fixture} with sink ${sink}`);
    });
} else {
    const expected = JSON.parse(await readFile(manifestPath, 'utf8'));
    await withNode(sourceBinary, fixture, async source => {
        const { sink, pruningPointHash } = await source.rpc('getBlockDagInfo');
        assert.equal(sink, expected.sink, 'Fixture tip changed');
        assert.equal(pruningPointHash, expected.genesis, 'Expected a fixture that can sync from genesis');
        console.log(JSON.stringify({ fixture, sourceBinary, receiverBinary, sink: expected.sink, blocks: expected.blocks }));
        let total = 0;
        let trials = 0;
        do {
            const destination = await mkdtemp(join(tmpdir(), 'ibd-receiver-'));
            try {
                await withNode(receiverBinary, destination, async receiver => {
                    assert.equal((await receiver.rpc('getSink')).sink, expected.genesis);
                    await receiver.rpc('addPeer', { peerAddress: { ip: '127.0.0.1', port: source.p2pPort }, isPermanent: false });
                    const deadline = performance.now() + Math.max(120_000, seconds * 2000);
                    while (!receiver.timing.end) {
                        source.check();
                        receiver.check();
                        if (performance.now() >= deadline) throw Error('Timed out waiting for successful P2P IBD');
                        await sleep(20);
                    }
                    const { start, headers, end } = receiver.timing;
                    assert(start < headers && headers <= end, 'Expected a complete header and body sync');
                    const { sink, virtualDaaScore } = await receiver.rpc('getBlockDagInfo');
                    assert.equal(sink, expected.sink);
                    assert.equal(virtualDaaScore, expected.blocks);
                    assert.equal(receiver.timing.headerCount, expected.blocks);
                    assert.equal(receiver.timing.bodyCount, expected.blocks);
                    const elapsed = (end - start) / 1000;
                    total += elapsed;
                    console.log(JSON.stringify({ trial: ++trials, seconds: elapsed, throughHeadersSeconds: (headers - start) / 1000 }));
                });
            } finally {
                await rm(destination, { recursive: true, force: true });
            }
            // For a time budget, round to the nearest whole download.
        } while (fixedTrials === undefined ? total + total / trials / 2 < seconds : trials < fixedTrials);
        console.log(JSON.stringify({ trials, measuredSeconds: total, meanSeconds: total / trials, blocksPerSecond: trials * expected.blocks / total }));
    });
}
