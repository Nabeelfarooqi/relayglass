// The whole release decision in one place. A file leaves quarantine only when antivirus called it
// clean and an authorized reviewer asked. "No match" on the training blocklist is not clean, and
// any status this function doesn't know, now or later, stays locked.
export function mayRelease({ scanStatus, reviewerAuthorized }) {
  return scanStatus === 'clean' && reviewerAuthorized === true;
}
