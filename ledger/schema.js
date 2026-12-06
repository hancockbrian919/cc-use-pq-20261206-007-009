export const schema = `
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
