// Run with Node.js 22+ and a release build of kaspad.
//   node testing/integration/ibd-bench.mjs prepare /tmp/ibd-fixture --kaspad=target/release/kaspad
//   node testing/integration/ibd-bench.mjs run /tmp/ibd-fixture --kaspad=target/release/kaspad
//
// Prepare mines a single simnet chain with one coinbase per block. Run replays
// the same chain over loopback into fresh databases for ~60s of measured IBD.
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
        seconds: { type: 'string', default: '60' },
    },
});
if (!['prepare', 'run'].includes(command) || !directory || extra.length) {
    throw Error('Usage: ibd-bench.mjs prepare|run FIXTURE [--kaspad=PATH] [--source-kaspad=PATH] [--blocks=20000] [--seconds=60]');
}
const fixture = resolve(directory);
const blocks = Number(values.blocks);
const seconds = Number(values.seconds);
assert(Number.isSafeInteger(blocks) && blocks > 0 && Number.isFinite(seconds) && seconds > 0);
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
        if (line.includes('IBD started with peer')) timing.start = performance.now();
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
        for (let i = 0; i < blocks; i++) {
            const { block } = await rpc('getBlockTemplate', { payAddress, extraData: [] });
            const { report } = await rpc('submitBlock', { block, allowNonDaaBlocks: false });
            assert.equal(report.type, 'success', JSON.stringify(report));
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
        assert.equal((await source.rpc('getSink')).sink, expected.sink, 'Fixture tip changed');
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
            // Round to the nearest whole download so every sample checks the final state.
        } while (total + total / trials / 2 < seconds);
        console.log(JSON.stringify({ trials, measuredSeconds: total, meanSeconds: total / trials, blocksPerSecond: trials * expected.blocks / total }));
    });
}
