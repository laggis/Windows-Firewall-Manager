const { execFileSync, spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

const SCRIPTS_DIR = path.join(__dirname, '..', 'scripts');

function isAdmin() {
  try {
    const result = spawnSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-Command',
        "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
      ],
      { encoding: 'utf8', windowsHide: true, timeout: 10000 }
    );
    return (result.stdout || '').trim().toLowerCase() === 'true';
  } catch {
    return false;
  }
}

function runScript(scriptName, payload) {
  const scriptPath = path.join(SCRIPTS_DIR, scriptName);
  if (!fs.existsSync(scriptPath)) {
    throw new Error(`PowerShell script not found: ${scriptName}`);
  }

  const tempFile = path.join(
    os.tmpdir(),
    `fw-mgr-${process.pid}-${Date.now()}.json`
  );

  try {
    fs.writeFileSync(tempFile, JSON.stringify(payload), 'utf8');

    const output = execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        scriptPath,
        '-PayloadPath',
        tempFile,
      ],
      {
        encoding: 'utf8',
        windowsHide: true,
        timeout: 120000,
        maxBuffer: 50 * 1024 * 1024,
      }
    );

    const trimmed = (output || '').trim();
    if (!trimmed) {
      return null;
    }

    try {
      return JSON.parse(trimmed);
    } catch {
      return { message: trimmed };
    }
  } catch (err) {
    const stderr = err.stderr ? String(err.stderr).trim() : '';
    const stdout = err.stdout ? String(err.stdout).trim() : '';
    let message = stderr || stdout || err.message || 'PowerShell command failed';

    try {
      const parsed = JSON.parse(stdout || stderr);
      if (parsed && parsed.error) {
        message = parsed.error;
      }
    } catch {
      /* use raw message */
    }

    const error = new Error(message);
    error.statusCode = 500;
    throw error;
  } finally {
    try {
      fs.unlinkSync(tempFile);
    } catch {
      /* ignore cleanup errors */
    }
  }
}

function getRules() {
  return runScript('get-rules.ps1', {});
}

function createRule(rule) {
  return runScript('new-rule.ps1', rule);
}

function removeRule(name) {
  return runScript('remove-rule.ps1', { name });
}

function toggleRule(name) {
  return runScript('toggle-rule.ps1', { name });
}

module.exports = {
  isAdmin,
  getRules,
  createRule,
  removeRule,
  toggleRule,
};
