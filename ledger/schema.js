export const baselineSchema = `
CREATE TABLE controller_state (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  registry TEXT NOT NULL,
  moment INTEGER NOT NULL
) STRICT;

CREATE TABLE grants (
  id TEXT PRIMARY KEY,
  location TEXT NOT NULL,
  applicant TEXT NOT NULL,
  terminal TEXT NOT NULL,
  request_id TEXT NOT NULL,
  request TEXT NOT NULL CHECK(json_valid(request)),
  requested_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('requested','installing','retiring','closed')),
  slot INTEGER,
  generation INTEGER,
  policy TEXT CHECK(policy IS NULL OR json_valid(policy)),
  fingerprint TEXT,
  approved_at INTEGER,
  expires_at INTEGER,
  retired_at INTEGER,
  retirement TEXT,
  closed_at INTEGER,
  UNIQUE(location, applicant, request_id),
  UNIQUE(location, slot, generation)
) STRICT;
CREATE UNIQUE INDEX exclusive_slot ON grants(location, slot) WHERE state IN ('installing','retiring');
CREATE UNIQUE INDEX exclusive_terminal ON grants(location, terminal) WHERE state != 'closed';
CREATE INDEX expiry_lookup ON grants(expires_at) WHERE state = 'installing';

CREATE TABLE work (
  grant_id TEXT NOT NULL REFERENCES grants(id),
  plane TEXT NOT NULL CHECK(plane IN ('edge','border')),
  phase TEXT NOT NULL CHECK(phase IN ('install','remove')),
  packet TEXT NOT NULL CHECK(json_valid(packet)),
  PRIMARY KEY(grant_id, plane, phase)
) STRICT, WITHOUT ROWID;

CREATE TABLE observations (
  grant_id TEXT NOT NULL REFERENCES grants(id),
  plane TEXT NOT NULL CHECK(plane IN ('edge','border')),
  seq INTEGER NOT NULL,
  phase TEXT NOT NULL CHECK(phase IN ('install','remove')),
  verdict TEXT NOT NULL,
  observed_at INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  digest TEXT NOT NULL,
  packet TEXT NOT NULL CHECK(json_valid(packet)),
  PRIMARY KEY(grant_id, plane, seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE actions (
  grant_id TEXT NOT NULL REFERENCES grants(id),
  actor TEXT NOT NULL,
  request_id TEXT NOT NULL,
  operation TEXT NOT NULL,
  payload TEXT NOT NULL CHECK(json_valid(payload)),
  result TEXT NOT NULL CHECK(json_valid(result)),
  PRIMARY KEY(grant_id, actor, request_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE audit (
  serial INTEGER PRIMARY KEY,
  location TEXT NOT NULL,
  grant_id TEXT NOT NULL REFERENCES grants(id),
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,
  event TEXT NOT NULL,
  detail TEXT NOT NULL CHECK(json_valid(detail))
) STRICT;
CREATE INDEX audit_location ON audit(location, serial);
CREATE INDEX audit_grant ON audit(grant_id, serial);
`;

// Control-side-loss workflow (baseline 009 -> alternative clearance).
// Every record is pinned to an exact address slot, address generation and security plane.
export const extensionSchema = `
CREATE TABLE outages (
  serial INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  location TEXT NOT NULL,
  grant_id TEXT NOT NULL REFERENCES grants(id),
  slot INTEGER NOT NULL,
  generation INTEGER NOT NULL,
  plane TEXT NOT NULL CHECK(plane IN ('edge','border')),
  controller_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  request_id TEXT NOT NULL,
  actor TEXT NOT NULL,
  at INTEGER NOT NULL,
  UNIQUE(grant_id, plane, generation),
  UNIQUE(grant_id, actor, request_id)
) STRICT;
CREATE INDEX outage_location ON outages(location, serial);

CREATE TABLE custodies (
  serial INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  location TEXT NOT NULL,
  grant_id TEXT NOT NULL REFERENCES grants(id),
  slot INTEGER NOT NULL,
  generation INTEGER NOT NULL,
  address TEXT NOT NULL,
  custodian TEXT NOT NULL,
  reason TEXT NOT NULL,
  request_id TEXT NOT NULL,
  actor TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('held','released')),
  receipt TEXT CHECK(receipt IS NULL OR json_valid(receipt)),
  started_at INTEGER NOT NULL,
  released_at INTEGER,
  UNIQUE(grant_id, slot, generation),
  UNIQUE(grant_id, actor, request_id)
) STRICT;
CREATE INDEX custody_location ON custodies(location, serial);

CREATE TABLE alt_evidence (
  serial INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  location TEXT NOT NULL,
  grant_id TEXT NOT NULL REFERENCES grants(id),
  slot INTEGER NOT NULL,
  generation INTEGER NOT NULL,
  plane TEXT NOT NULL CHECK(plane IN ('edge','border')),
  inspector TEXT NOT NULL,
  seq INTEGER NOT NULL,
  phase TEXT NOT NULL CHECK(phase IN ('remove','install')),
  verdict TEXT NOT NULL CHECK(verdict IN ('cleared','residual','verified','deviation')),
  observed_at INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  digest TEXT NOT NULL UNIQUE,
  packet TEXT NOT NULL CHECK(json_valid(packet)),
  accepted_at INTEGER,
  accepted_by TEXT,
  accept_request_id TEXT,
  UNIQUE(grant_id, plane, inspector, seq)
) STRICT;
CREATE INDEX alt_grant ON alt_evidence(grant_id, serial);

CREATE TABLE config_changes (
  serial INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  location TEXT NOT NULL,
  grant_id TEXT NOT NULL REFERENCES grants(id),
  slot INTEGER NOT NULL,
  generation INTEGER NOT NULL,
  plane TEXT NOT NULL CHECK(plane IN ('edge','border','both')),
  kind TEXT NOT NULL,
  detail TEXT NOT NULL,
  request_id TEXT NOT NULL,
  actor TEXT NOT NULL,
  at INTEGER NOT NULL,
  UNIQUE(grant_id, actor, request_id)
) STRICT;
CREATE INDEX config_change_grant ON config_changes(grant_id, serial);

CREATE TABLE late_reports (
  serial INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  location TEXT NOT NULL,
  grant_id TEXT NOT NULL,
  plane TEXT NOT NULL,
  generation INTEGER NOT NULL,
  digest TEXT NOT NULL UNIQUE,
  packet TEXT NOT NULL CHECK(json_valid(packet)),
  adjudication TEXT NOT NULL CHECK(json_valid(adjudication)),
  actor TEXT NOT NULL,
  arrived_at INTEGER NOT NULL
) STRICT;
CREATE INDEX late_report_location ON late_reports(location, serial);
`;

export const schema = baselineSchema + extensionSchema;
export const migrationV2 = extensionSchema;
export const schemaVersion = 2;
