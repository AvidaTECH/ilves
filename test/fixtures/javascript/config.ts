export const ALGORITHM = 'RS256' as const;

export enum Algorithms {
  Elliptic = 'ES256',
  Secret = 'HS256',
}

export function pick() {
  return { algorithm: process.env.JWT_ALGORITHM ?? 'ES384' } as const;
}

export default {
  jwt: { algorithm: 'RS384' },
};
