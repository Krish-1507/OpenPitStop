import { AsyncLocalStorage } from "node:async_hooks";

/** Fingerprint of the repository state a verification ran against. */
export interface CandidateBinding {
  schema: 1;
  repo: string;
  digest: string;
  head: string | null;
  clean: boolean;
  engine: string;
  policy: string;
}

const context = new AsyncLocalStorage<CandidateBinding | null>();

export function activeCandidate(): CandidateBinding | null | undefined { return context.getStore(); }

export function withCandidate<T>(binding: CandidateBinding | null, run: () => T): T {
  return context.run(binding, run);
}
