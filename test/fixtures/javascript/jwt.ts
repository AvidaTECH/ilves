import jwt, { type SignOptions } from 'jsonwebtoken';
import { SignJWT, jwtVerify } from 'jose';
import defaults, { ALGORITHM, Algorithms, pick } from './config.js';
import * as settings from './config';

const options: SignOptions = { algorithm: ALGORITHM, expiresIn: '1h' }; // expect: RSA signature

export class Tokens {
  private readonly algorithm = Algorithms.Elliptic; // expect: ECDSA signature

  constructor(private readonly key: string) {}

  sign(payload: object): string {
    return jwt.sign(payload, this.key, options); // expect: RSA signature
  }

  signElliptic(payload: object): string {
    return jwt.sign(payload, this.key, { ...options, algorithm: this.algorithm }); // expect: ECDSA signature
  }

  signSecret(payload: object): string {
    return jwt.sign(payload, this.key, { algorithm: 'HS256' });
  }

  signDefault(payload: object): string {
    return jwt.sign(payload, this.key, { expiresIn: '1h' });
  }

  verify(token: string): unknown {
    return jwt.verify(token, this.key, { algorithms: ['PS256', 'HS256'] }); // expect: RSA signature
  }

  verifyAny(token: string): unknown {
    return jwt.verify(token, this.key);
  }

  viaModule(payload: object): string {
    return jwt.sign(payload, this.key, { algorithm: settings.ALGORITHM }); // expect: RSA signature
  }

  viaDefault(payload: object): string {
    return jwt.sign(payload, this.key, { algorithm: defaults.jwt.algorithm }); // expect: RSA signature
  }

  viaFunction(payload: object): string {
    return jwt.sign(payload, this.key, pick()); // expect: ECDSA signature
  }
}

export async function modern(key: CryptoKey): Promise<string> {
  const token = await new SignJWT({ sub: 'x' })
    .setProtectedHeader({ alg: 'EdDSA' }) // expect: EdDSA signature
    .sign(key);
  await jwtVerify(token, key, { algorithms: ['RS512'] }); // expect: RSA signature
  return token;
}
