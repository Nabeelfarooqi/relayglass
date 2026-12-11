import assert from 'node:assert/strict';
import test from 'node:test';
import { cleanOldLabs } from '../scripts/clean-old-labs.mjs';

const claims = 'claims-access-monitor';
const defense = 'netdefense-1795465071-93534';
const projectKey = 'com.docker.compose.project';
const traffic = 'claims-network-defense-traffic:local';
const kali = 'claims-investigator-kali:0123456789abcdef0123';
const id = number => number.toString(16).padStart(64, '0');

function image(tag, number) {
  const [Repository, Tag] = tag.split(':');
  return { Repository, Tag, ID: 'sha256:' + id(number) };
}

function container(number, project, service, row) {
  return {
    Id: id(number), Name: '/' + [project, service, '1'].join('-'), Image: row.ID,
    Config: { Image: row.Repository + ':' + row.Tag, Cmd: [],
      Labels: { [projectKey]: project, 'com.docker.compose.service': service } },
    HostConfig: { AutoRemove: false }, State: { Running: true },
  };
}

function network(number, project, name) {
  return { Id: id(number), Name: project + '_' + name,
    Labels: { [projectKey]: project, 'com.docker.compose.network': name } };
}

// Record exact mutation commands so extra force/volume flags or unexpected targets fail the test.
function docker({ containers = [], networks = [], images = [], inspectImage, inspectNetwork } = {}) {
  const writes = [];
  function run(args) {
    const [kind, action] = args;
    const last = args.at(-1);
    if (kind === 'info') return 'linux\n';
    if (kind === 'container' && action === 'ls') return containers.map(c => c.Id).join('\n');
    if (kind === 'network' && action === 'ls') return networks.map(n => n.Id).join('\n');
    if (kind === 'container' && action === 'inspect') return JSON.stringify([containers.find(c => c.Id === last)]);
    if (kind === 'network' && action === 'inspect') {
      if (inspectNetwork) return inspectNetwork(last);
      return JSON.stringify([networks.find(n => n.Id === last)]);
    }
    if (kind === 'image' && action === 'ls') return images.map(row => JSON.stringify(row)).join('\n');
    if (kind === 'image' && action === 'inspect') {
      if (inspectImage) return inspectImage(last);
      return images.find(row => row.Repository + ':' + row.Tag === last).ID;
    }
    writes.push(args.join(' '));
    return '';
  }
  return { run, writes };
}

test('cleanup selects the retired labs and preserves volumes, other services and shared images', () => {
  const pg = image('postgres:17', 101);
  const sender = image(traffic, 102);
  const sensorTag = defense + '-sensor:latest';
  const sensor = image(sensorTag, 103);
  const workstation = image(kali, 104);
  const av = image('clamav/clamav:1.4', 105);
  const manager = image('wazuh/wazuh-manager:4.14.11', 106);
  const db = container(1, claims, 'db', pg);
  db.Mounts = [{ Type: 'volume', Name: claims + '_claims_data', Destination: '/var/lib/postgresql/data' }];
  const stopped = container(2, defense, 'sender', sender);
  stopped.State.Running = false;
  const unrelated = container(3, 'other-project', 'sender', sender);
  const sharedNetwork = network(24, claims, 'default');
  sharedNetwork.Containers = { [unrelated.Id]: { Name: unrelated.Name } };
  const relay = container(4, 'jarvis-soc', 'clamav', av);
  relay.Mounts = [{ Type: 'volume', Name: 'jarvis-soc_signatures', Destination: '/var/lib/clamav' }];
  const fixtures = docker({
    containers: [db, stopped, unrelated, relay, container(5, claims, 'new-service', pg)],
    networks: [network(21, defense, 'simulation'), network(22, 'jarvis-soc', 'default'), network(23, claims, 'extra'), sharedNetwork],
    images: [pg, sender, sensor, workstation, av, manager, image('netdefense-example-sensor:latest', 107)],
  });
  cleanOldLabs(fixtures.run, () => {});
  assert.deepEqual(fixtures.writes.toSorted(), [
    'container stop ' + db.Id, 'container rm ' + db.Id, 'container rm ' + stopped.Id,
    'network rm ' + id(21), 'image rm --no-prune ' + sensorTag, 'image rm --no-prune ' + kali,
  ].toSorted());
  assert.ok(fixtures.writes.indexOf('container stop ' + db.Id) < fixtures.writes.indexOf('container rm ' + db.Id));
});

test('cleanup leaves an empty inventory and a retagged lab image alone', () => {
  for (const fixtures of [docker(), docker({ images: [image(traffic, 1)], inspectImage: () => 'sha256:' + id(2) })]) {
    cleanOldLabs(fixtures.run, () => {});
    assert.deepEqual(fixtures.writes, []);
  }
});

test('standalone Kali cleanup recognizes the lab shell and keeps a different shell using the same image', () => {
  const row = image(kali, 301);
  const session = {
    Id: id(31), Name: '/case-session', Image: row.ID, State: { Running: true },
    Config: { Image: kali, Labels: null, Cmd: ['bash', '--noprofile', '--norc'] },
    HostConfig: { AutoRemove: true, NetworkMode: 'none' },
    Mounts: [{ Type: 'bind', Destination: '/evidence' }],
  };
  const other = { ...session, Id: id(32), Name: '/personal-shell', Mounts: [] };
  const fixtures = docker({ containers: [session, other], images: [row] });
  cleanOldLabs(fixtures.run, () => {});
  assert.deepEqual(fixtures.writes, ['container stop ' + session.Id]);
});

test('failure to inspect a candidate aborts cleanup before any mutation', () => {
  const fixtures = docker({
    containers: [container(1, claims, 'db', image('postgres:17', 201))],
    networks: [network(11, claims, 'default')],
    inspectNetwork() { throw new Error('Docker disconnected'); },
  });
  assert.throws(() => cleanOldLabs(fixtures.run, () => {}), /Docker disconnected/);
  assert.deepEqual(fixtures.writes, []);
});
