const MAX_NAME_LENGTH = 256;
const MAX_DESC_LENGTH = 512;
const MAX_PORT_LENGTH = 64;

const DIRECTIONS = new Set(['Inbound', 'Outbound']);
const ACTIONS = new Set(['Allow', 'Block']);
const PROTOCOLS = new Set(['TCP', 'UDP', 'Any']);
const PROFILES = new Set(['Domain', 'Private', 'Public', 'Any']);

/** Reject characters that could alter PowerShell command structure. */
const UNSAFE_PATTERN = /[`$;|&<>(){}\[\]\\'"@\r\n]/;

function assertSafeString(value, fieldName, maxLen) {
  if (typeof value !== 'string') {
    throw new Error(`${fieldName} must be a string`);
  }
  const trimmed = value.trim();
  if (!trimmed) {
    throw new Error(`${fieldName} is required`);
  }
  if (trimmed.length > maxLen) {
    throw new Error(`${fieldName} exceeds maximum length of ${maxLen}`);
  }
  if (UNSAFE_PATTERN.test(trimmed)) {
    throw new Error(`${fieldName} contains invalid characters`);
  }
  return trimmed;
}

function sanitizePort(value, fieldName) {
  if (value === undefined || value === null || value === '') {
    return 'Any';
  }
  const str = String(value).trim();
  if (str.toLowerCase() === 'any') {
    return 'Any';
  }
  if (str.length > MAX_PORT_LENGTH) {
    throw new Error(`${fieldName} is too long`);
  }
  if (!/^[0-9,\-\s]+$/.test(str)) {
    throw new Error(`${fieldName} must be a port number, range, comma list, or Any`);
  }
  const parts = str.split(',').map((p) => p.trim());
  for (const part of parts) {
    if (part.includes('-')) {
      const [start, end] = part.split('-').map((n) => parseInt(n.trim(), 10));
      if (Number.isNaN(start) || Number.isNaN(end) || start < 1 || end > 65535 || start > end) {
        throw new Error(`${fieldName} has an invalid port range`);
      }
    } else {
      const port = parseInt(part, 10);
      if (Number.isNaN(port) || port < 1 || port > 65535) {
        throw new Error(`${fieldName} has an invalid port`);
      }
    }
  }
  return str.replace(/\s+/g, '');
}

function sanitizeEnum(value, allowed, fieldName) {
  const str = String(value).trim();
  if (!allowed.has(str)) {
    throw new Error(`${fieldName} must be one of: ${[...allowed].join(', ')}`);
  }
  return str;
}

function sanitizeRuleName(name) {
  return assertSafeString(name, 'Name', MAX_NAME_LENGTH);
}

function sanitizeDescription(desc) {
  if (!desc || String(desc).trim() === '') {
    return '';
  }
  return assertSafeString(String(desc), 'Description', MAX_DESC_LENGTH);
}

function sanitizeSearchQuery(q) {
  if (!q || typeof q !== 'string') {
    return '';
  }
  const trimmed = q.trim().slice(0, 128);
  if (UNSAFE_PATTERN.test(trimmed)) {
    throw new Error('Search query contains invalid characters');
  }
  return trimmed;
}

function sanitizeNewRule(body) {
  return {
    name: sanitizeRuleName(body.name),
    description: sanitizeDescription(body.description),
    direction: sanitizeEnum(body.direction, DIRECTIONS, 'Direction'),
    action: sanitizeEnum(body.action, ACTIONS, 'Action'),
    protocol: sanitizeEnum(body.protocol, PROTOCOLS, 'Protocol'),
    localPort: sanitizePort(body.localPort, 'Local Port'),
    remotePort: sanitizePort(body.remotePort, 'Remote Port'),
    profile: sanitizeEnum(body.profile, PROFILES, 'Profile'),
  };
}

module.exports = {
  sanitizeNewRule,
  sanitizeRuleName,
  sanitizeSearchQuery,
  DIRECTIONS,
  ACTIONS,
  PROTOCOLS,
  PROFILES,
};
