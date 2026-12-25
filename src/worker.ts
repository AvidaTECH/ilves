import { parentPort, workerData } from 'node:worker_threads';
import type { FoundFile } from './files.ts';
import { fileReader, type WorkerInput } from './read.ts';

/** A thread that reads and parses the files it is given. It gets one batch at a time. */
const { root, languages } = workerData as WorkerInput;
const read = await fileReader(root, languages);
parentPort?.on('message', (files: FoundFile[]) => {
  read(files).then(
    (parsed) => parentPort?.postMessage(parsed),
    (error: unknown) => {
      throw error;
    },
  );
});
