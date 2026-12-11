import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const networkProject = /^(?:claims-network-defense|netdefense-[0-9]+-[0-9]+)$/;
const kaliImage = /^claims-investigator-kali:[0-9a-f]{20}$/;
const sensorImage = /^(?:claims-network-defense|netdefense-[0-9]+-[0-9]+)-sensor:latest$/;
const trafficImage = 'claims-network-defense-traffic:local';
const projectLabel = 'com.docker.compose.project';

function isOldContainer(container) {
  // Docker can delete anonymous volumes automatically when an --rm container exits.
  if (container.HostConfig.AutoRemove && container.Mounts?.some(m => m.Type === 'volume')) return false;
  const { Image: image, Labels: labels, Cmd: cmd } = container.Config;
  const project = labels?.[projectLabel];
  const service = labels?.['com.docker.compose.service'];
  if (project === 'claims-access-monitor') return service === 'db' && image === 'postgres:17';
  if (networkProject.test(project)) {
    if (service === 'report') return image === 'python:3.12-slim-bookworm';
    if (service === 'sensor') return image === project + '-sensor' || image === project + '-sensor:latest';
    return ['approved', 'unapproved', 'sender'].includes(service) && image === trafficImage;
  }
  if (project || !kaliImage.test(image) || !container.HostConfig.AutoRemove ||
      container.HostConfig.NetworkMode !== 'none') return false;
  const evidenceMount = container.Mounts?.some(m => m.Type === 'bind' && m.Destination === '/evidence');
  const args = JSON.stringify(cmd);
  return evidenceMount && (args === '["node","/opt/claims-lab/scripts/investigate.mjs","--output","/evidence"]' ||
    args === '["bash","--noprofile","--norc"]');
}

function isOldNetwork(network) {
  const project = network.Labels?.[projectLabel];
  const logical = network.Labels?.['com.docker.compose.network'];
  return network.Name === project + '_' + logical &&
    ((project === 'claims-access-monitor' && logical === 'default') ||
    (networkProject.test(project) && logical === 'simulation'));
}

function lines(output) {
  return output.trim().split(/\r?\n/).filter(Boolean);
}

// run accepts a Docker argument array, returns stdout and throws on command failure.
export function cleanOldLabs(run, log = console.log) {
  if (run(['info', '--format', '{{.OSType}}']).trim() !== 'linux') {
    throw new Error('Start the Docker Desktop Linux engine, then retry.');
  }
  function inspectAll(kind, options) {
    const ids = lines(run([kind, 'ls', ...options, '--format', '{{.ID}}']));
    return ids.map(id => {
      const [object] = JSON.parse(run([kind, 'inspect', id]));
      if (!object || object.Id !== id) throw new Error('Could not verify Docker ' + kind + ' ' + id);
      return object;
    });
  }
  const containers = inspectAll('container', ['--all', '--no-trunc']);
  const networks = inspectAll('network', ['--no-trunc', '--filter', 'label=' + projectLabel]).filter(isOldNetwork);
  const images = lines(run(['image', 'ls', '--no-trunc', '--format', '{{json .}}']))
    .map(row => {
      const { Repository, Tag, ID } = JSON.parse(row);
      return { tag: Repository + ':' + Tag, id: ID };
    })
    .filter(({ tag }) => tag === trafficImage || kaliImage.test(tag) || sensorImage.test(tag));
  const old = containers.filter(isOldContainer);
  const oldIds = new Set(old.map(c => c.Id));
  const retainedImages = new Set(containers.filter(c => !old.includes(c)).map(c => c.Image));
  if (!old.length && !networks.length && !images.length) {
    log('No old lab containers, networks or tagged images found on this PC.');
    return;
  }

  for (const c of old) {
    log('Removing old lab container ' + c.Name);
    if (c.State.Running) run(['container', 'stop', c.Id]);
    // Containers launched with --rm disappear when Docker stops them.
    if (!(c.State.Running && c.HostConfig.AutoRemove)) run(['container', 'rm', c.Id]);
  }
  for (const network of networks) {
    if (Object.keys(network.Containers ?? {}).some(id => !oldIds.has(id))) {
      log('Keeping ' + network.Name + ' because another container is attached.');
      continue;
    }
    log('Removing old lab network ' + network.Name);
    run(['network', 'rm', network.Id]);
  }
  for (const { tag, id } of images) {
    if (retainedImages.has(id)) {
      log('Keeping ' + tag + ' because another container references its image.');
      continue;
    }
    if (run(['image', 'inspect', '--format', '{{.Id}}', tag]).trim() !== id) {
      log('Keeping ' + tag + ' because its image ID changed during cleanup.');
      continue;
    }
    log('Removing old lab image tag ' + tag);
    run(['image', 'rm', '--no-prune', tag]);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (process.platform !== 'win32') throw new Error('Run this command in Windows PowerShell on your Docker Desktop PC.');
    const env = { ...process.env };
    delete env.DOCKER_CONTEXT;
    delete env.DOCKER_HOST;
    const run = args => execFileSync('docker', ['--host', 'npipe:////./pipe/dockerDesktopLinuxEngine', ...args], {
      encoding: 'utf8', windowsHide: true, env, maxBuffer: 16 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    cleanOldLabs(run);
    console.log('\nDocker disk usage after the check:\n' + run(['system', 'df']).trim());
  } catch (error) {
    console.error(String(error.stderr || error.message).trim());
    process.exitCode = 1;
  }
}
