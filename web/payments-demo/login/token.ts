import jwt from 'jsonwebtoken';

/** Invented code for the sample report. */
export const createToken = (user: string, key: string): string => jwt.sign({ sub: user }, key, { algorithm: 'RS256', expiresIn: '15m' });
export const readToken = (token: string, key: string): unknown => jwt.verify(token, key, { algorithms: ['RS256'] });
