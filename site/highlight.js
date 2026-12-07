// A small dependency-free syntax highlighter: comments, strings, numbers, keywords.
const words = (s) => new Set(s.split(" "));
const KEYWORDS = {
  python: words("False None True and as assert async await break case class continue def del elif else except finally for from global if import in is lambda match nonlocal not or pass raise return try while with yield"),
  go: words("break case chan const continue default defer else fallthrough false for func go goto if import interface iota map nil package range return select struct switch true type var"),
  rust: words("Self as async await break const continue crate dyn else enum extern false fn for if impl in let loop match mod move mut pub ref return self static struct super trait true type unsafe use where while"),
  ts: words("as async await break case catch class const continue default delete do else export extends false finally for from function if implements import in instanceof interface let new null of readonly return super switch this throw true try type typeof undefined var void while yield"),
  kotlin: words("as break by catch class companion const continue data do else enum false finally for fun if import in interface internal is lateinit null object open operator override package private protected public return sealed super this throw true try typealias val var when while"),
  elixir: words("after alias and case catch cond def defmodule defp defstruct do else end false fn for if import in nil not or raise receive require rescue true try unless use when with"),
  zig: words("align and anytype break catch comptime const continue defer else enum errdefer error export false fn for if inline null or orelse packed pub return struct switch test true try undefined union unreachable var void while"),
  java: words("abstract boolean break byte case catch char class const continue default do double else enum extends false final finally float for if implements import instanceof int interface long new null package private protected public record return short static super switch this throw throws true try var void while"),
};
const TYPES = {
  python: words("bool bytes dict float int list set str tuple"),
  go: words("any bool byte error float64 int int64 rune string uint uint32 uint64 uint8"),
  rust: words("bool char f64 i32 i64 str u128 u16 u32 u64 u8 usize"),
  ts: words("any boolean bigint never number string unknown"),
  java: words(""),
  kotlin: words("Any Boolean Byte ByteArray Char Double Int IntArray List Long Map MutableList MutableMap Pair String UInt ULong Unit"),
  elixir: words(""),
  zig: words("bool f64 i32 i64 isize u1 u128 u16 u32 u64 u8 usize"),
};
const C_COMMENT = String.raw`\/\/[^\n]*|\/\*[\s\S]*?\*\/`;
const DQ = String.raw`"(?:\\.|[^"\\\n])*"`;
const SQ = String.raw`'(?:\\.|[^'\\\n])*'`;
const CHAR = String.raw`'(?:\\.|[^'\\\n])'`;
const SYNTAX = {
  python: { comment: String.raw`#[^\n]*`, string: String.raw`[rbfRBF]{0,2}(?:"""[\s\S]*?"""|'''[\s\S]*?'''|${DQ}|${SQ})` },
  go: { comment: C_COMMENT, string: `${DQ}|\`[^\`]*\`|${CHAR}` },
  rust: { comment: C_COMMENT, string: `b?${DQ}|b?${CHAR}` },
  ts: { comment: C_COMMENT, string: `${DQ}|${SQ}|\`(?:\\\\.|[^\`\\\\])*\`` },
  java: { comment: C_COMMENT, string: `"""[\\s\\S]*?"""|${DQ}|${CHAR}` },
  kotlin: { comment: C_COMMENT, string: `"""[\\s\\S]*?"""|${DQ}|${CHAR}` },
  elixir: { comment: String.raw`#[^\n]*`, string: `"""[\\s\\S]*?"""|${DQ}|:[a-z_][\\w]*[?!]?` },
  zig: { comment: String.raw`\/\/[^\n]*`, string: `${DQ}|${CHAR}` },
};
const NUMBER = String.raw`\b(?:0[xX][\da-fA-F_]+|\d[\d_]*(?:\.\d+)?)\w*`;
const IDENT = String.raw`[A-Za-z_$][\w$]*`;
const cache = {};

function tokenize(code, lang) {
  const syn = SYNTAX[lang];
  if (!syn) return [["", code]];
  const re = (cache[lang] ??= new RegExp(
    `(?<comment>${syn.comment})|(?<string>${syn.string})|(?<number>${NUMBER})|(?<ident>${IDENT})`, "g"));
  const out = [];
  let last = 0;
  for (const m of code.matchAll(re)) {
    if (m.index > last) out.push(["", code.slice(last, m.index)]);
    const g = m.groups;
    let cls = g.comment ? "com" : g.string ? "str" : g.number ? "num" : "";
    if (g.ident) {
      if (KEYWORDS[lang].has(g.ident)) cls = "kw";
      else if (TYPES[lang].has(g.ident)) cls = "typ";
      else if (code[m.index + m[0].length] === "(") cls = "fn";
      else if (/^[A-Z][A-Za-z0-9]*[a-z]/.test(g.ident)) cls = "typ";
    }
    out.push([cls, m[0]]);
    last = m.index + m[0].length;
  }
  if (last < code.length) out.push(["", code.slice(last)]);
  return out;
}

/** Returns an array of line elements (span.l) with highlighted tokens. */
export function highlightLines(code, lang) {
  const lines = [];
  let line = document.createElement("span");
  line.className = "l";
  for (const [cls, text] of tokenize(code.replace(/\n$/, ""), lang)) {
    text.split("\n").forEach((part, i) => {
      if (i > 0) {
        lines.push(line);
        line = document.createElement("span");
        line.className = "l";
      }
      if (!part) return;
      if (cls) {
        const s = document.createElement("span");
        s.className = cls;
        s.textContent = part;
        line.append(s);
      } else line.append(part);
    });
  }
  lines.push(line);
  for (const l of lines) if (!l.childNodes.length) l.append(" ");
  return lines;
}
