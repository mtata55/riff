/**
 * Tests for the small pure-function bits of `getriff login`.
 *
 * The flow itself (loopback / device-grant orchestration) is integration-
 * tested by exercising real keystore writes via test/bin/keystore.test.ts
 * and by the loopback test. This file just covers parsing.
 */
import { describe, it, expect } from 'vitest';
import { parseLoginArgs, normalizeServerUrl } from '../../src/bin/login.js';

describe('login: parseLoginArgs', () => {
  it('defaults the server to app.getriff.org', () => {
    const r = parseLoginArgs([]);
    expect(r.server).toBe('https://app.getriff.org');
    expect(r.forceDeviceFlow).toBe(false);
    expect(r.agents).toBeUndefined();
  });

  it('accepts a positional server argument', () => {
    const r = parseLoginArgs(['abc.xyz']);
    expect(r.server).toBe('https://abc.xyz');
  });

  it('parses --device-flow', () => {
    const r = parseLoginArgs(['--device-flow']);
    expect(r.forceDeviceFlow).toBe(true);
  });

  it('parses --agent list', () => {
    const r = parseLoginArgs(['--agent', 'claude,gemini,codex']);
    expect(r.agents).toEqual(['claude', 'gemini', 'codex']);
  });

  it('combines positional server with flags', () => {
    const r = parseLoginArgs(['abc.xyz', '--device-flow', '--agent', 'claude']);
    expect(r.server).toBe('https://abc.xyz');
    expect(r.forceDeviceFlow).toBe(true);
    expect(r.agents).toEqual(['claude']);
  });
});

describe('login: normalizeServerUrl', () => {
  it('strips trailing punctuation pasted from prose', () => {
    expect(normalizeServerUrl('https://app.getriff.org.')).toBe('https://app.getriff.org');
    expect(normalizeServerUrl('app.getriff.org/.')).toBe('https://app.getriff.org');
    expect(normalizeServerUrl('localhost:3100,')).toBe('http://localhost:3100');
  });
  it('preserves a full https URL', () => {
    expect(normalizeServerUrl('https://app.getriff.org')).toBe('https://app.getriff.org');
  });

  it('strips trailing slash', () => {
    expect(normalizeServerUrl('https://app.getriff.org/')).toBe('https://app.getriff.org');
  });

  it('adds https:// to bare hostnames', () => {
    expect(normalizeServerUrl('abc.xyz')).toBe('https://abc.xyz');
  });

  it('uses http:// for localhost', () => {
    expect(normalizeServerUrl('localhost:3100')).toBe('http://localhost:3100');
    expect(normalizeServerUrl('127.0.0.1:3100')).toBe('http://127.0.0.1:3100');
  });

  it('preserves http:// when explicitly given', () => {
    expect(normalizeServerUrl('http://example.test')).toBe('http://example.test');
  });
});
