import { readFileSync } from 'node:fs';
import { recipeFile } from './recipes.ts';

export const readRecipe = (name: string): string => readFileSync(new URL('../recipes/' + recipeFile(name), import.meta.url), 'utf8');
