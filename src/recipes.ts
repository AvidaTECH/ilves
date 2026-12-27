import { readFileSync } from 'node:fs';
import type { Purpose } from './algorithms.ts';
import type { LanguageId } from './model.ts';

/** Complete programs that show the replacement. The names are used by 'ilves recipe'. */
const RECIPES: Record<string, { title: string; file: string; language: LanguageId; use: 'encrypt' | 'sign' }> = {
  'java-encrypt': { title: 'Encrypt data, Java only', file: 'java/JdkEncrypt.java', language: 'java', use: 'encrypt' },
  'java-encrypt-bouncycastle': { title: 'Encrypt data, Java with Bouncy Castle', file: 'java/BouncyCastleEncrypt.java', language: 'java', use: 'encrypt' },
  'java-sign': { title: 'Sign data, Java only', file: 'java/JdkSign.java', language: 'java', use: 'sign' },
  'java-sign-bouncycastle': { title: 'Sign data, Java with Bouncy Castle', file: 'java/BouncyCastleSign.java', language: 'java', use: 'sign' },
  'dotnet-encrypt': { title: 'Encrypt data, .NET only', file: 'dotnet/DotNetEncrypt.cs', language: 'csharp', use: 'encrypt' },
  'dotnet-sign': { title: 'Sign data, .NET only', file: 'dotnet/DotNetSign.cs', language: 'csharp', use: 'sign' },
  'dotnet-bouncycastle': { title: 'Encrypt and sign data, .NET with Bouncy Castle', file: 'dotnet/BouncyCastle.cs', language: 'csharp', use: 'encrypt' },
  'node-encrypt': { title: 'Encrypt data, Node.js only', file: 'node/encrypt.mjs', language: 'javascript', use: 'encrypt' },
  'node-sign': { title: 'Sign data, Node.js only', file: 'node/sign.mjs', language: 'javascript', use: 'sign' },
  'go-encrypt': { title: 'Encrypt data, Go only', file: 'go/encrypt.go', language: 'go', use: 'encrypt' },
  'go-sign': { title: 'Sign data, Go only', file: 'go/sign.go', language: 'go', use: 'sign' },
};

export const recipeNames = (): string[] => Object.keys(RECIPES);

/** What an example shows, for readers of the HTML report. */
export const recipeTitle = (name: string): string => RECIPES[name]?.title ?? name;

export function recipesFor(file: string, purpose: Purpose): string[] {
  const language: LanguageId = file.toLowerCase().endsWith('.cs') ? 'csharp' : /\.go$/i.test(file) ? 'go' : /\.[cm]?[jt]sx?$/i.test(file) ? 'javascript' : 'java';
  const use = purpose === 'signature' ? 'sign' : 'encrypt';
  return Object.entries(RECIPES)
    .filter(([name, recipe]) => recipe.language === language && (purpose === 'unknown' || recipe.use === use || name === 'dotnet-bouncycastle'))
    .map(([name]) => name);
}

export function readRecipe(name: string): string {
  const recipe = Object.hasOwn(RECIPES, name) ? RECIPES[name] : undefined;
  if (!recipe) throw new Error('Unknown recipe. Choose one of: ' + recipeNames().join(', '));
  return readFileSync(new URL('../recipes/' + recipe.file, import.meta.url), 'utf8');
}
