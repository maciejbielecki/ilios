// Small wording helpers shared by the sentences on the Agents, Systems, Modules and Rules pages.

/** "is" for 0 or 1, "are" for more: "0 of 1 host is reporting", "1 of 2 agents is reporting", "2 of 3 agents are reporting". */
export const isAre = (n: number): 'is' | 'are' => (n <= 1 ? 'is' : 'are');

/** "1 host", "2 hosts". */
export const countOf = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;

/** "N of M noun(s) is/are verb": the verb agrees with N (0 and 1 are singular). */
export const nOfM = (n: number, m: number, noun: string, verb: string): string => `${n} of ${countOf(m, noun)} ${isAre(n)} ${verb}`;
