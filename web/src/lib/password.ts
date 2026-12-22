/** The server's password rule (crates/ilios-server/src/auth/password.rs), said before the form is sent. */
export const PASSWORD_RULE = 'At least 10 characters. It must not contain the user name. A few unrelated words are easier to remember than one complicated one.';

/** Why the server would refuse this password, or null. The server checks again and has the last word. */
export function passwordProblem(password: string, username: string): string | null {
  const chars = [...password];
  if (chars.length < 10) return 'The password needs at least 10 characters.';
  if (new TextEncoder().encode(password).length > 1024) return 'The password is too long.';
  if (username && password.toLowerCase().includes(username.toLowerCase())) return 'The password must not contain the user name.';
  if (chars.every((c) => c === chars[0])) return 'The password must not be one character repeated.';
  return null;
}
