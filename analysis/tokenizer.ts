// ── Quote-aware tokenizer infrastructure ──
//
// Canonical implementation of quote-tracking used by splitPipeline, splitOnPipe,
// splitIntoSegments, tokenize, and tokenizeSegment. Eliminates 4+ duplicated
// state machines across the codebase.

// ── Shared quote-tracking state machine ──

/**
 * Process one character through the quote-tracking state machine.
 * Returns { append: string, advance: number } to tell the caller what to append
 * and how many characters to advance.
 */
function processChar(
  cmd: string,
  i: number,
  inSingleQuote: boolean,
  inDoubleQuote: boolean,
  inAnsi: boolean,
  enableAnsi: boolean,
  skipQuoteChars: boolean,
  handleEscapes: boolean,
): { append: string; advance: number; inSingleQuote: boolean; inDoubleQuote: boolean; inAnsi: boolean } {
  const ch = cmd[i];
  const next = i + 1 < cmd.length ? cmd[i + 1] : null;

  // Inside single quote
  if (inSingleQuote) {
    if (ch === "'") {
      return {
        append: skipQuoteChars ? "" : ch,
        advance: 1,
        inSingleQuote: false,
        inDoubleQuote: false,
        inAnsi: false,
      };
    }
    return { append: ch, advance: 1, inSingleQuote: true, inDoubleQuote: false, inAnsi: false };
  }

  // Inside double quote
  if (inDoubleQuote) {
    if (handleEscapes && ch === '\\' && next) {
      return { append: next, advance: 2, inSingleQuote: false, inDoubleQuote: true, inAnsi: false };
    }
    if (ch === '"' && (i === 0 || cmd[i - 1] !== "\\")) {
      return {
        append: skipQuoteChars ? "" : ch,
        advance: 1,
        inSingleQuote: false,
        inDoubleQuote: false,
        inAnsi: false,
      };
    }
    return { append: ch, advance: 1, inSingleQuote: false, inDoubleQuote: true, inAnsi: false };
  }

  // Inside ANSI-C string ($'...') — `'` closes, backslash escapes decode
  if (inAnsi) {
    if (ch === "'") {
      return {
        append: "",
        advance: 1,
        inSingleQuote: false,
        inDoubleQuote: false,
        inAnsi: false,
      };
    }
    if (ch === "\\" && next) {
      const end = ansiEscapeEnd(cmd, i);
      return {
        append: decodeAnsiCEscapes(cmd.slice(i, end)),
        advance: end - i,
        inSingleQuote: false,
        inDoubleQuote: false,
        inAnsi: true,
      };
    }
    return { append: ch, advance: 1, inSingleQuote: false, inDoubleQuote: false, inAnsi: true };
  }

  // Outside quotes — check for quote entry
  // $'...' (ANSI-C quoting) and $"..." (locale double quoting) both decode at
  // runtime; the $ is syntax, not part of the word. Dropping it here makes the
  // decoded content visible to path/credential checks (e.g. cat $'\x2fetc\x2fpasswd').
  if (enableAnsi && ch === "$" && next === "'" && !isEscapedAt(cmd, i)) {
    return { append: "", advance: 2, inSingleQuote: false, inDoubleQuote: false, inAnsi: true };
  }
  if (enableAnsi && ch === "$" && next === '"' && !isEscapedAt(cmd, i)) {
    return { append: "", advance: 2, inSingleQuote: false, inDoubleQuote: true, inAnsi: false };
  }
  if (ch === "'") {
    return {
      append: skipQuoteChars ? "" : ch,
      advance: 1,
      inSingleQuote: true,
      inDoubleQuote: false,
      inAnsi: false,
    };
  }
  if (ch === '"') {
    return {
      append: skipQuoteChars ? "" : ch,
      advance: 1,
      inSingleQuote: false,
      inDoubleQuote: true,
      inAnsi: false,
    };
  }

  // Normal character
  return { append: ch, advance: 1, inSingleQuote: false, inDoubleQuote: false, inAnsi: false };
}

// ── ANSI-C string ($'...') decoding ──────────────────────────────────────

/**
 * Decode the contents of an ANSI-C quoted string ($'...'), matching bash semantics:
 *   \a \b \e \E \f \n \r \t \v \\ \' \" \?   simple escapes
 *   \cX                    control character (X & 0x1f)
 *   \xHH (1-2 hex)         \uHHHH (1-4 hex)  \UHHHHHHHH (1-8 hex)
 *   \NNN (1-3 octal)
 * Unrecognized escapes retain the backslash (bash keeps `\q` as `\q`).
 */
export function decodeAnsiCEscapes(content: string): string {
  let out = "";
  let i = 0;
  while (i < content.length) {
    const ch = content[i];
    if (ch !== "\\") { out += ch; i++; continue; }
    const next = content[i + 1];
    if (next === undefined) { out += "\\"; i++; continue; }
    switch (next) {
      case "a": out += "\x07"; i += 2; continue;
      case "b": out += "\x08"; i += 2; continue;
      case "e": case "E": out += "\x1b"; i += 2; continue;
      case "f": out += "\x0c"; i += 2; continue;
      case "n": out += "\n"; i += 2; continue;
      case "r": out += "\r"; i += 2; continue;
      case "t": out += "\t"; i += 2; continue;
      case "v": out += "\x0b"; i += 2; continue;
      case "\\": case "'": case '"': case "?": out += next; i += 2; continue;
      case "c": {
        const c = content[i + 2];
        if (c !== undefined) {
          const code = c.charCodeAt(0) & 0x1f;
          if (code === 0) return out; // Bash truncates $'...' at NUL (\c@)
          out += String.fromCharCode(code);
          i += 3;
          continue;
        }
        out += "\\c"; i += 2; continue;
      }
      case "x": case "u": case "U": {
        const maxDigits = next === "x" ? 2 : next === "u" ? 4 : 8;
        let j = i + 2;
        let hex = "";
        while (j < content.length && hex.length < maxDigits && /[0-9a-fA-F]/.test(content[j])) {
          hex += content[j]; j++;
        }
        if (hex) {
          const cp = parseInt(hex, 16);
          if (cp === 0) return out; // Bash truncates $'...' at NUL
          // > U+10FFFF is invalid — bash silently drops it; never let
          // String.fromCodePoint throw (would crash the permission gate).
          out += cp > 0x10ffff ? "\ufffd" : String.fromCodePoint(cp);
          i = j;
          continue;
        }
        out += "\\" + next; i += 2; continue; // no digits — bash keeps the escape
      }
      default:
        if (next >= "0" && next <= "7") {
          let j = i + 1;
          let oct = "";
          while (j < content.length && oct.length < 3 && content[j] >= "0" && content[j] <= "7") {
            oct += content[j]; j++;
          }
          const code = parseInt(oct, 8) & 0xff;
          if (code === 0) return out; // Bash truncates $'...' at NUL
          out += String.fromCharCode(code);
          i = j;
          continue;
        }
        out += "\\" + next; i += 2; continue; // unrecognized — backslash retained
    }
  }
  return out;
}

/** End index (exclusive) of the escape sequence starting at `\` (index i). */
function ansiEscapeEnd(s: string, i: number): number {
  const next = s[i + 1];
  if (next === undefined) return i + 1;
  if (next === "x" || next === "u" || next === "U") {
    const max = next === "x" ? 2 : next === "u" ? 4 : 8;
    let j = i + 2;
    while (j < s.length && j - (i + 2) < max && /[0-9a-fA-F]/.test(s[j])) j++;
    return j;
  }
  if (next >= "0" && next <= "7") {
    let j = i + 1;
    while (j < s.length && j - (i + 1) < 3 && s[j] >= "0" && s[j] <= "7") j++;
    return j;
  }
  if (next === "c" && i + 2 < s.length) return i + 3;
  return i + 2;
}

/** True if the char at idx is escaped by an odd number of preceding backslashes. */
function isEscapedAt(cmd: string, idx: number): boolean {
  let count = 0;
  for (let j = idx - 1; j >= 0 && cmd[j] === "\\"; j--) count++;
  return count % 2 === 1;
}

// ── Public utilities ──

/**
 * Split predicate: returns { push: boolean, skip: number, append?: string } when a split point is found.
 * push=true → push current buffer before split. skip=N → advance N chars instead of normal advance.
 * append → text to append to current buffer (e.g. "||" to preserve double pipe).
 */
type SplitPredicate = (ch: string, rest: string, inSingleQuote: boolean, inDoubleQuote: boolean) => { push: boolean; skip: number; append?: string } | null;

/**
 * Unified tokenizer: runs the quote-tracking state machine and applies a split predicate.
 * @param cmd - Command string to process
 * @param split - Split predicate (null for whitespace-only tokenization)
 * @param skipQuoteChars - Strip quote characters from output
 * @param handleEscapes - Handle escape sequences in double quotes
 * @param trimInput - Trim input before processing
 * @param pushTrimmed - Trim each token before pushing
 */
function tokenizeWithSplit(
  cmd: string,
  split: SplitPredicate | null,
  skipQuoteChars: boolean,
  handleEscapes: boolean,
  trimInput: boolean,
  pushTrimmed: boolean,
  enableAnsi: boolean,
): string[] {
  const parts: string[] = [];
  let current = "";
  let inSingleQuote = false;
  let inDoubleQuote = false;
  let inAnsi = false;
  const s = trimInput ? cmd.trim() : cmd;
  let i = 0;

  while (i < s.length) {
    const { append, advance, inSingleQuote: sq, inDoubleQuote: dq, inAnsi: an } = processChar(
      s, i, inSingleQuote, inDoubleQuote, inAnsi, enableAnsi, skipQuoteChars, handleEscapes,
    );
    inSingleQuote = sq;
    inDoubleQuote = dq;
    inAnsi = an;

    // If inside quotes, just append
    if (inSingleQuote || inDoubleQuote || inAnsi) {
      current += append;
      i += advance;
      continue;
    }

    // Check split predicate
    if (split) {
      // An unquoted backslash escapes the next char: `echo a\|b` runs ONE
      // command whose argument is the literal `a|b`, so a splitter must never
      // see that `|` (same for `\;` and `\&`). Both chars stay in the output
      // verbatim — the signature and operand consumers read this text, so
      // decoding the escape here would misreport what the command says.
      // `handleEscapes` (used by other callers) decodes, which is why the
      // guard lives here rather than in the caller's flag.
      if (s[i] === "\\" && i + 1 < s.length) {
        current += s[i] + s[i + 1];
        i += 2;
        continue;
      }
      const result = split(append, s.slice(i + 1), false, false);
      if (result) {
        if (result.push) {
          const token = pushTrimmed ? current.trim() : current;
          if (token) parts.push(token);
          current = "";
        }
        if (result.append) current += result.append;
        i += result.skip;
        continue;
      }
    }

    // Whitespace delimiter (for tokenization)
    if (!split && /\s/.test(append)) {
      if (current) {
        parts.push(current);
        current = "";
      }
      i += advance;
      continue;
    }

    // Skip empty append (quote boundaries when skipQuoteChars=true)
    if (append === "") { i += advance; continue; }

    current += append;
    i += advance;
  }

  const last = pushTrimmed ? current.trim() : current;
  if (last) parts.push(last);
  return parts;
}

/**
 * Split a command on pipe operator | (not ||).
 * Respects single and double quotes.
 */
export function splitOnPipe(cmd: string): string[] {
  return tokenizeWithSplit(cmd, (ch, rest) => {
    // Skip double pipe (||) — not a pipe operator, preserve in output
    if (ch === "|" && rest.startsWith("|")) return { push: false, skip: 2, append: "||" };
    // |& (tee pipe) — consume both chars as single operator
    if (ch === "|" && rest.startsWith("&")) return { push: true, skip: 2 };
    if (ch === "|") return { push: true, skip: 1 };
    return null;
  }, false, false, false, true, false);
}

/**
 * Split a command into segments on &&, ||, ; operators (respecting quotes).
 * Pipes (|) are kept within a segment.
 */
export function splitIntoSegments(cmd: string): string[] {
  return tokenizeWithSplit(cmd, (ch, rest) => {
    // 2-char chain operators (&&, ||)
    if ((ch === "&" && rest.startsWith("&")) ||
        (ch === "|" && rest.startsWith("|"))) {
      return { push: true, skip: 2 };
    }
    // Semicolon separator (but not =)
    if (ch === ";" && !rest.startsWith("=")) {
      return { push: true, skip: 1 };
    }
    return null;
  }, false, false, false, true, false);
}

/**
 * Tokenize a shell command respecting quotes.
 * Preserves quote characters in tokens.
 */
export function tokenize(cmd: string): string[] {
  return tokenizeWithSplit(cmd, null, false, false, false, false, false);
}

/**
 * A token plus its quoting facts (see tokenizeSegmentQuoted).
 * quoted — some content came from a quoted span (single/double/ANSI-C):
 *   shell operators and glob chars inside quoted spans are DATA, not syntax
 *   (the `;` in `node -e '…'` is not a command separator).
 * unquotedGlob — a glob char sits OUTSIDE the quoted spans: the word can
 *   still expand at runtime even when partly quoted (`a*b'c'`).
 * quotedWhole — the word's content comes ENTIRELY from quoted spans (a partly
 *   quoted word is not whole: `link;"x"` has an unquoted `;`, which IS shell
 *   syntax). Only a whole word may be treated as a single operand: its
 *   internal operators are data and its glob chars cannot expand.
 */
export interface QuotedToken {
  text: string;
  quoted: boolean;
  unquotedGlob: boolean;
  /** True when `{` or `}` appeared outside quotes (brace expansion). */
  unquotedBrace?: boolean;
  quotedWhole: boolean;
  /** True when the token contains an unescaped, non-single-quoted `$` or backtick. */
  hasExpansion?: boolean;
}

/**
 * tokenizeSegment with per-token quoting facts. Output text is IDENTICAL to
 * tokenizeSegment (quote chars stripped, ANSI-C decoded, input trimmed) —
 * tokenizeSegment is defined over this — plus, per token, whether it
 * contained quoted content and whether a glob char is unquoted. The
 * permission checks need the facts because a quoted word is ONE shell word:
 * its internal operators/globs are data, never runtime syntax.
 */
export function tokenizeSegmentQuoted(cmd: string): QuotedToken[] {
  const parts: QuotedToken[] = [];
  let current = "";
  let quoted = false;
  let unquotedGlob = false;
  let unquotedBrace = false;
  let unquotedChars = 0;
  let hasExpansion = false;
  let inSingleQuote = false;
  let inDoubleQuote = false;
  let inAnsi = false;
  const s = cmd.trim(); // tokenizeSegment's trimInput=true
  const push = () => {
    if (current) {
      parts.push({
        text: current,
        quoted,
        unquotedGlob,
        ...(unquotedBrace ? { unquotedBrace: true } : {}),
        quotedWhole: quoted && unquotedChars === 0,
        hasExpansion,
      });
    }
    current = "";
    quoted = false;
    unquotedGlob = false;
    unquotedBrace = false;
    unquotedChars = 0;
    hasExpansion = false;
  };
  let i = 0;
  while (i < s.length) {
    const wasSingleOrAnsi = inSingleQuote || inAnsi;
    const wasDouble = inDoubleQuote;
    const wasQuoted = wasSingleOrAnsi || wasDouble;
    // POSIX bash line continuation: `\` + newline outside single/$'...' quotes
    // splices the physical lines before word splitting (so `FOO=1 \\\nBAR=2 cmd`
    // does not leave a stray `\` word between env assignments).
    if (!wasSingleOrAnsi && s[i] === "\\" && (s[i + 1] === "\n" || (s[i + 1] === "\r" && s[i + 2] === "\n"))) {
      i += s[i + 1] === "\r" ? 3 : 2;
      continue;
    }
    // Outside any quote, `\'` and `\"` are a single LITERAL quote character
    // (the `'…'\''x'\''…'` idiom for embedding a quote in a single-quoted
    // word), not a quote delimiter. Without this the `\` is emitted verbatim
    // and the following `'` OPENS a quote, so the word loses its quote
    // character and the run after it is seen as quoted (D-c ledger: a node -e
    // payload carrying `'\''result'\''` reached the floor as a glob-bearing
    // word → "unverifiable glob" on text that names no path).
    if (!wasQuoted && s[i] === "\\" && (s[i + 1] === "'" || s[i + 1] === '"')) {
      current += s[i + 1];
      quoted = true;
      i += 2;
      continue;
    }
    const { append, advance, inSingleQuote: sq, inDoubleQuote: dq, inAnsi: an } = processChar(
      s, i, inSingleQuote, inDoubleQuote, inAnsi, true, true, true,
    );
    inSingleQuote = sq;
    inDoubleQuote = dq;
    inAnsi = an;

    if (
      (append === "$" || append === "`") &&
      !wasSingleOrAnsi && !sq && !an &&
      advance === 1 &&
      (wasDouble || !isEscapedAt(s, i))
    ) {
      hasExpansion = true;
    }

    // If inside quotes, just append (mirrors tokenizeWithSplit's null-split
    // path — the post-state quoted check; a closing quote appends "").
    if (sq || dq || an) {
      current += append;
      if (wasQuoted) quoted = true;
      i += advance;
      continue;
    }

    // Whitespace delimiter (outside quotes only — a decoded space INSIDE an
    // ANSI-C string is word content, e.g. $'a b').
    if (append !== "" && !wasQuoted && /\s/.test(append)) {
      push();
      i += advance;
      continue;
    }

    // Skip empty append (quote boundaries / $ prefix when quotes are stripped).
    if (append === "") { i += advance; continue; }

    if (!wasQuoted) {
      unquotedChars += append.length;
      for (const c of append) {
        if (c === "*" || c === "?" || c === "[") unquotedGlob = true;
        if (c === "{" || c === "}") unquotedBrace = true;
      }
    } else {
      quoted = true;
    }
    current += append;
    i += advance;
  }
  push();
  return parts;
}

/**
 * Tokenize a shell segment respecting quotes.
 * Strips quote characters and handles escape sequences in double quotes.
 */
export function tokenizeSegment(cmd: string): string[] {
  // enableAnsi=true: decode $'...' (and $"...") content so runtime-decoded
  // paths/credentials are visible to permission checks.
  return tokenizeSegmentQuoted(cmd).map((t) => t.text);
}
