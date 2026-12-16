import { describe, expect, it } from 'vitest';
import { padMessage, unpadMessage } from '../sphinx/payload';
import { payloadFormatStatus } from './act-tagging';

describe('payload format evidence', () => {
  it('reports only format acceptance for different well-formed messages', () => {
    const encode = new TextEncoder();
    const decode = new TextDecoder();
    const messages = ['Library opens at nine', 'Library opens at noon'];
    for (const message of messages) {
      const decoded = unpadMessage(padMessage(encode.encode(message)));
      expect(decode.decode(decoded.message!)).toBe(message);
      expect(payloadFormatStatus(decoded)).toBe('format accepted');
    }
  });

  it('distinguishes missing delivery from invalid format', () => {
    expect(payloadFormatStatus(undefined)).toBe('not reached');
    expect(payloadFormatStatus(unpadMessage(new Uint8Array(0)))).toBe('format rejected');
  });
});
