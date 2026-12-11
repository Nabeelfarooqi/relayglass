export function composeBriefing({ worker, files = [], evidence, report }) {
  if (!worker) return 'Waiting for the gateway. Refresh the console to check the scanner connection.';
  const messages = [];
  const scanner = worker.paused ? 'paused' : worker.activeId ? 'scanning a file' : 'running';
  messages.push('The scanner is ' + scanner + '.');
  if (files.length) {
    messages.push(files.length + (files.length === 1 ? ' file is' : ' files are') + ' in quarantine.');
  } else {
    messages.push('The queue is empty. Run the drill to send two harmless samples through the gateway.');
  }

  if (evidence?.requests?.length) {
    const locked = evidence.requests.filter(request => request.status === 423).length;
    messages.push('In this drill, the gateway returned HTTP 423 Locked on ' +
      locked + ' of ' + evidence.requests.length + ' download requests.');
    if (locked < evidence.requests.length) messages.push('Review the other responses in the evidence export.');
  }

  if (report) {
    const correlated = report.files.filter(file => file.rows.some(row => row.rule === 110504)).length;
    const signatures = report.files.filter(file => file.rows.some(row => row.rule === 110501)).length;
    const drillIds = new Set((evidence?.files || []).map(file => file.id));
    const same = drillIds.size === report.files.length && report.files.every(file => drillIds.has(file.id));
    messages.push((same ? 'For these files, Wazuh' : 'In the last completed replay, Wazuh') +
      ' found repeated denials on ' + correlated + ' of ' + report.files.length +
      ' files and a signature match on ' + signatures + '.');
  } else if (evidence?.passed) {
    messages.push('Open Wazuh and run the replay to see which rules matched these events.');
  }
  return messages.join(' ');
}

let stopBriefing;

export function closeBriefing() {
  stopBriefing?.();
  stopBriefing = undefined;
}

export function openBriefing(state) {
  closeBriefing();
  const output = document.getElementById('operator-brief');
  const button = document.getElementById('speak-brief');
  const briefing = composeBriefing(state);
  output.textContent = briefing;
  button.hidden = true;
  const speech = window.speechSynthesis;
  if (!speech || typeof window.SpeechSynthesisUtterance !== 'function') return;

  let voice;
  let current;
  function updateVoices() {
    const voices = speech.getVoices().filter(item => item.localService && /^en(?:[-_]|$)/i.test(item.lang));
    voice = voices.find(item => item.default) || voices[0];
    button.hidden = !voice;
  }
  function reset() {
    current = undefined;
    button.textContent = 'Read briefing aloud';
  }
  function play() {
    if (current) {
      speech.cancel();
      reset();
      return;
    }
    updateVoices();
    if (!voice) return;
    const utterance = new SpeechSynthesisUtterance(briefing);
    utterance.voice = voice;
    utterance.lang = voice.lang;
    utterance.onend = utterance.onerror = () => {
      if (current === utterance) reset();
    };
    current = utterance;
    button.textContent = 'Stop reading';
    speech.speak(utterance);
  }
  reset();
  updateVoices();
  speech.addEventListener('voiceschanged', updateVoices);
  button.addEventListener('click', play);
  stopBriefing = () => {
    if (current) speech.cancel();
    reset();
    button.removeEventListener('click', play);
    speech.removeEventListener('voiceschanged', updateVoices);
  };
}
