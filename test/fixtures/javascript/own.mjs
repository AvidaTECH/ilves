// No crypto library is used here. The settings are clear without one, the other names are not.
export const sign = (algorithm) => ({ algorithm });
export const label = { algorithm: 'RS256', alg: 'ES256' }; // expect: RSA signature // expect: ECDSA signature
export const notes = { title: 'RS256', algorithm: 'HS256', algebra: 'RSA' };
export default function verify(token) {
  return token === 'RSA';
}
