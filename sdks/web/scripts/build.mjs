#!/usr/bin/env node
/**
 * Zero-dependency Node 22+/26 build script for @ogs-studio/ogsdk-web.
 * Emits:
 *   - dist/esm/ (tree-shakeable ESM modules + per-profile entrypoints + .d.ts declarations)
 *   - dist/umd/ogsdk-store-safe.min.js (strict STORE_SAFE UMD bundle exposing window.OGSDK.init)
 *   - dist/umd/ogsdk-web.min.js (WEB_PORTAL_MINIAPP UMD bundle exposing window.OGSDK.init)
 * Enforces post-build STORE_SAFE forbidden-token scanning and Chrome 83 compatibility checks.
 */

import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { dirname, join, posix, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const __dirname = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = resolve(__dirname, "..");
const REPO_ROOT = resolve(WEB_ROOT, "../..");
const SRC_DIR = resolve(WEB_ROOT, "src");
const DIST_DIR = resolve(WEB_ROOT, "dist");
const DIST_ESM_DIR = resolve(DIST_DIR, "esm");
const DIST_UMD_DIR = resolve(DIST_DIR, "umd");

const CHROME_83_FORBIDDEN_TOKENS = [
  "Object.hasOwn",
  ".replaceAll(",
  "randomUUID(",
  "AbortSignal.timeout(",
];

function walkFiles(dir) {
  const results = [];
  for (const entry of readdirSync(dir).sort()) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      results.push(...walkFiles(full));
    } else {
      results.push(full);
    }
  }
  return results;
}

function toPosix(relPath) {
  return relPath.split("\\").join("/");
}

function writeOut(filePath, content) {
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, content, "utf-8");
}

function rewriteTsSpecifiersToJs(code) {
  return code.replace(
    /((?:from|import)\s+["'])(\.\.?\/[^"']+?)\.ts(["'])/g,
    "$1$2.js$3",
  );
}

/**
 * Strips TypeScript annotations using Node's native stripTypeScriptTypes
 * and normalizes relative .ts imports to .js for ESM output.
 */
function transpileToEsm(tsSource) {
  const stripped = stripTypeScriptTypes(tsSource, { mode: "strip" });
  const rewritten = rewriteTsSpecifiersToJs(stripped);
  const cleanedLines = rewritten
    .split("\n")
    .map((line) => line.replace(/[ \t]+$/g, ""));
  // Collapse runs of >2 blank lines caused by stripped type blocks
  const compacted = [];
  let blankRun = 0;
  for (const line of cleanedLines) {
    if (line.trim().length === 0) {
      blankRun += 1;
      if (blankRun <= 1) {
        compacted.push("");
      }
    } else {
      blankRun = 0;
      compacted.push(line);
    }
  }
  return `${compacted.join("\n").trim()}\n`;
}

/**
 * Safe lexical comment stripper & whitespace compactor for UMD .min.js output.
 * Preserves single-quoted, double-quoted, template strings, and regex literals.
 */
function stripCommentsAndCompact(jsCode) {
  let out = "";
  const n = jsCode.length;
  let i = 0;
  let lastNonWs = "";
  let lastIdent = "";

  const REGEX_PREV_KEYWORDS = new Set([
    "return",
    "throw",
    "case",
    "typeof",
    "void",
    "delete",
    "in",
    "of",
    "instanceof",
    "new",
    "else",
    "do",
    "yield",
    "await",
  ]);

  function canStartRegex() {
    if (lastNonWs === "") return true;
    if ("([{:;,=!?&|+-*%^~<>".indexOf(lastNonWs) !== -1) return true;
    if (REGEX_PREV_KEYWORDS.has(lastIdent)) return true;
    return false;
  }

  while (i < n) {
    const ch = jsCode[i];
    const next = i + 1 < n ? jsCode[i + 1] : "";

    // Line comment
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < n && jsCode[i] !== "\n") {
        i += 1;
      }
      continue;
    }

    // Block comment
    if (ch === "/" && next === "*") {
      i += 2;
      while (i + 1 < n && !(jsCode[i] === "*" && jsCode[i + 1] === "/")) {
        i += 1;
      }
      i += 2;
      out += " ";
      continue;
    }

    // Single or double quoted string
    if (ch === "'" || ch === '"') {
      const quote = ch;
      out += ch;
      i += 1;
      while (i < n) {
        const c = jsCode[i];
        out += c;
        i += 1;
        if (c === "\\" && i < n) {
          out += jsCode[i];
          i += 1;
        } else if (c === quote) {
          break;
        }
      }
      lastNonWs = quote;
      lastIdent = "";
      continue;
    }

    // Template literal
    if (ch === "`") {
      out += ch;
      i += 1;
      let exprDepth = 0;
      while (i < n) {
        const c = jsCode[i];
        if (c === "\\" && i + 1 < n) {
          out += c + jsCode[i + 1];
          i += 2;
          continue;
        }
        if (exprDepth === 0 && c === "$" && jsCode[i + 1] === "{") {
          out += "${";
          i += 2;
          exprDepth = 1;
          continue;
        }
        if (exprDepth > 0) {
          if (c === "{") exprDepth += 1;
          else if (c === "}") exprDepth -= 1;
          out += c;
          i += 1;
          continue;
        }
        out += c;
        i += 1;
        if (c === "`") {
          break;
        }
      }
      lastNonWs = "`";
      lastIdent = "";
      continue;
    }

    // Regex literal
    if (ch === "/" && canStartRegex()) {
      out += ch;
      i += 1;
      let inClass = false;
      while (i < n) {
        const c = jsCode[i];
        out += c;
        i += 1;
        if (c === "\\" && i < n) {
          out += jsCode[i];
          i += 1;
        } else if (c === "[") {
          inClass = true;
        } else if (c === "]") {
          inClass = false;
        } else if (c === "/" && !inClass) {
          break;
        }
      }
      while (i < n && /[a-z]/i.test(jsCode[i])) {
        out += jsCode[i];
        i += 1;
      }
      lastNonWs = "/";
      lastIdent = "";
      continue;
    }

    // Identifier tracking
    if (/[A-Za-z0-9_$]/.test(ch)) {
      let ident = "";
      while (i < n && /[A-Za-z0-9_$]/.test(jsCode[i])) {
        ident += jsCode[i];
        i += 1;
      }
      out += ident;
      lastNonWs = ident[ident.length - 1];
      lastIdent = ident;
      continue;
    }

    out += ch;
    if (!/\s/.test(ch)) {
      lastNonWs = ch;
      lastIdent = "";
    }
    i += 1;
  }

  return out
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .join("\n");
}

/**
 * Generates clean .d.ts declarations directly from erasable TypeScript source files
 * without external npm dependencies.
 */
function generateDeclarationFile(tsSource) {
  const out = [];
  const src = rewriteTsSpecifiersToJs(tsSource);
  const len = src.length;
  let i = 0;

  function skipWsAndComments() {
    while (i < len) {
      if (/\s/.test(src[i])) {
        i += 1;
      } else if (src[i] === "/" && src[i + 1] === "/") {
        while (i < len && src[i] !== "\n") i += 1;
      } else if (src[i] === "/" && src[i + 1] === "*") {
        i += 2;
        while (i + 1 < len && !(src[i] === "*" && src[i + 1] === "/")) i += 1;
        i += 2;
      } else {
        break;
      }
    }
  }

  function readUntilBalanced(openCh, closeCh) {
    let depth = 0;
    const start = i;
    while (i < len) {
      const c = src[i];
      if (c === "'" || c === '"' || c === "`") {
        const q = c;
        i += 1;
        while (i < len) {
          if (src[i] === "\\") {
            i += 2;
            continue;
          }
          if (src[i] === q) {
            i += 1;
            break;
          }
          i += 1;
        }
        continue;
      }
      if (c === "/" && src[i + 1] === "/") {
        while (i < len && src[i] !== "\n") i += 1;
        continue;
      }
      if (c === "/" && src[i + 1] === "*") {
        i += 2;
        while (i + 1 < len && !(src[i] === "*" && src[i + 1] === "/")) i += 1;
        i += 2;
        continue;
      }
      if (c === openCh) depth += 1;
      else if (c === closeCh) {
        depth -= 1;
        if (depth === 0) {
          i += 1;
          return src.slice(start, i);
        }
      }
      i += 1;
    }
    return src.slice(start);
  }

  function readStatementEnd() {
    let brace = 0;
    let paren = 0;
    let bracket = 0;
    const start = i;
    while (i < len) {
      const c = src[i];
      if (c === "'" || c === '"' || c === "`") {
        const q = c;
        i += 1;
        while (i < len) {
          if (src[i] === "\\") {
            i += 2;
            continue;
          }
          if (src[i] === q) {
            i += 1;
            break;
          }
          i += 1;
        }
        continue;
      }
      if (c === "/" && src[i + 1] === "/") {
        while (i < len && src[i] !== "\n") i += 1;
        continue;
      }
      if (c === "/" && src[i + 1] === "*") {
        i += 2;
        while (i + 1 < len && !(src[i] === "*" && src[i + 1] === "/")) i += 1;
        i += 2;
        continue;
      }
      if (c === "{") brace += 1;
      else if (c === "}") brace -= 1;
      else if (c === "(") paren += 1;
      else if (c === ")") paren -= 1;
      else if (c === "[") bracket += 1;
      else if (c === "]") bracket -= 1;
      else if (c === ";" && brace === 0 && paren === 0 && bracket === 0) {
        i += 1;
        return src.slice(start, i);
      }
      i += 1;
    }
    return src.slice(start);
  }

  function emitClassDeclaration(header, bodyBlock) {
    const inner = bodyBlock.slice(1, -1);
    const lines = [header + " {"];
    let p = 0;
    const n = inner.length;
    const skipInner = () => {
      while (p < n) {
        if (/\s/.test(inner[p])) p += 1;
        else if (inner[p] === "/" && inner[p + 1] === "/") {
          while (p < n && inner[p] !== "\n") p += 1;
        } else if (inner[p] === "/" && inner[p + 1] === "*") {
          p += 2;
          while (p + 1 < n && !(inner[p] === "*" && inner[p + 1] === "/")) p += 1;
          p += 2;
        } else break;
      }
    };
    while (p < n) {
      skipInner();
      if (p >= n) break;
      const memberStart = p;
      let brace = 0;
      let paren = 0;
      let angle = 0;
      let seenParen = false;
      let sigEnd = -1;
      while (p < n) {
        const c = inner[p];
        if (c === "'" || c === '"' || c === "`") {
          const q = c;
          p += 1;
          while (p < n) {
            if (inner[p] === "\\") {
              p += 2;
              continue;
            }
            if (inner[p] === q) {
              p += 1;
              break;
            }
            p += 1;
          }
          continue;
        }
        if (c === "/" && inner[p + 1] === "/") {
          while (p < n && inner[p] !== "\n") p += 1;
          continue;
        }
        if (c === "/" && inner[p + 1] === "*") {
          p += 2;
          while (p + 1 < n && !(inner[p] === "*" && inner[p + 1] === "/")) p += 1;
          p += 2;
          continue;
        }
        if (c === "=" && inner[p + 1] === ">") {
          p += 2;
          continue;
        }
        if (c === "(") {
          paren += 1;
          seenParen = true;
        } else if (c === ")") {
          paren -= 1;
        } else if (c === "<" && paren === 0) {
          angle += 1;
        } else if (c === ">" && paren === 0 && angle > 0) {
          angle -= 1;
        } else if (c === "{" && paren === 0 && angle === 0 && seenParen) {
          // Distinguish inline object return type (`): { ... } {`) from method body `{`
          let prev = p - 1;
          while (prev >= memberStart && /\s/.test(inner[prev])) prev -= 1;
          const prevCh = prev >= memberStart ? inner[prev] : "";
          if (prevCh === ":" || prevCh === "|" || prevCh === "&") {
            let td = 1;
            p += 1;
            while (p < n && td > 0) {
              if (inner[p] === "{") td += 1;
              else if (inner[p] === "}") td -= 1;
              p += 1;
            }
            continue;
          }
          sigEnd = p;
          brace = 1;
          p += 1;
          while (p < n && brace > 0) {
            const bc = inner[p];
            if (bc === "'" || bc === '"' || bc === "`") {
              const q = bc;
              p += 1;
              while (p < n) {
                if (inner[p] === "\\") {
                  p += 2;
                  continue;
                }
                if (inner[p] === q) {
                  p += 1;
                  break;
                }
                p += 1;
              }
              continue;
            }
            if (bc === "/" && inner[p + 1] === "/") {
              while (p < n && inner[p] !== "\n") p += 1;
              continue;
            }
            if (bc === "/" && inner[p + 1] === "*") {
              p += 2;
              while (p + 1 < n && !(inner[p] === "*" && inner[p + 1] === "/")) p += 1;
              p += 2;
              continue;
            }
            if (bc === "{") brace += 1;
            else if (bc === "}") brace -= 1;
            p += 1;
          }
          break;
        } else if (c === ";" && paren === 0 && brace === 0 && angle === 0) {
          sigEnd = p;
          p += 1;
          break;
        }
        p += 1;
      }
      if (sigEnd < 0) break;
      let sig = inner.slice(memberStart, sigEnd).trim();
      if (!sig || sig.startsWith("private ")) {
        continue;
      }
      if (!seenParen) {
        const eqIdx = sig.indexOf("=");
        if (eqIdx > 0) {
          sig = sig.slice(0, eqIdx).trim();
        }
      } else {
        sig = sig.replace(/^(protected\s+|public\s+|static\s+)?async\s+/, "$1");
      }
      lines.push(`  ${sig};`);
    }
    lines.push("}");
    return lines.join("\n");
  }

  while (i < len) {
    skipWsAndComments();
    if (i >= len) break;

    const rest = src.slice(i);

    if (rest.startsWith("import ")) {
      const stmt = readStatementEnd().trim();
      if (stmt.startsWith("import type ")) {
        out.push(stmt);
      } else {
        // Convert runtime imports into import type so referenced types resolve cleanly in .d.ts
        const m = /^import\s+\{([\s\S]*?)\}\s+from\s+(["'][^"']+["'])\s*;?$/.exec(stmt);
        if (m) {
          const names = m[1]
            .split(",")
            .map((s) => s.trim().replace(/^type\s+/, ""))
            .filter(Boolean);
          if (names.length > 0) {
            out.push(`import type { ${names.join(", ")} } from ${m[2]};`);
          }
        }
      }
      continue;
    }

    if (rest.startsWith("export * ")) {
      out.push(readStatementEnd().trim());
      continue;
    }

    if (rest.startsWith("export {")) {
      out.push(readStatementEnd().trim());
      continue;
    }

    if (rest.startsWith("export interface ")) {
      const start = i;
      const bracePos = src.indexOf("{", i);
      if (bracePos < 0) break;
      i = bracePos;
      readUntilBalanced("{", "}");
      out.push(src.slice(start, i).trim());
      continue;
    }

    if (rest.startsWith("export type ")) {
      out.push(readStatementEnd().trim());
      continue;
    }

    if (rest.startsWith("export class ")) {
      const start = i;
      const bracePos = src.indexOf("{", i);
      if (bracePos < 0) break;
      const header = src
        .slice(start, bracePos)
        .trim()
        .replace(/^export class /, "export declare class ");
      i = bracePos;
      const body = readUntilBalanced("{", "}");
      out.push(emitClassDeclaration(header, body));
      continue;
    }

    if (rest.startsWith("export function ") || rest.startsWith("export async function ")) {
      const start = i;
      let paren = 0;
      let angle = 0;
      let seenParen = false;
      let bodyStart = -1;
      let j = i;
      while (j < len) {
        const c = src[j];
        if (c === "'" || c === '"' || c === "`") {
          const q = c;
          j += 1;
          while (j < len) {
            if (src[j] === "\\") {
              j += 2;
              continue;
            }
            if (src[j] === q) {
              j += 1;
              break;
            }
            j += 1;
          }
          continue;
        }
        if (c === "=" && src[j + 1] === ">") {
          j += 2;
          continue;
        }
        if (c === "(") {
          paren += 1;
          seenParen = true;
        } else if (c === ")") {
          paren -= 1;
        } else if (c === "<" && paren === 0) {
          angle += 1;
        } else if (c === ">" && paren === 0 && angle > 0) {
          angle -= 1;
        } else if (c === "{" && paren === 0 && angle === 0 && seenParen) {
          // Only skip `{` if immediately preceded by `:`, `|`, or `&` (object type literal)
          let prev = j - 1;
          while (prev >= start && /\s/.test(src[prev])) prev -= 1;
          const prevCh = prev >= start ? src[prev] : "";
          if (prevCh === ":" || prevCh === "|" || prevCh === "&") {
            let td = 1;
            j += 1;
            while (j < len && td > 0) {
              if (src[j] === "{") td += 1;
              else if (src[j] === "}") td -= 1;
              j += 1;
            }
            continue;
          }
          bodyStart = j;
          break;
        }
        j += 1;
      }
      if (bodyStart < 0) break;
      const sig = src
        .slice(start, bodyStart)
        .trim()
        .replace(/^export\s+(?:async\s+)?function\s+/, "export declare function ");
      i = bodyStart;
      readUntilBalanced("{", "}");
      out.push(`${sig};`);
      continue;
    }

    if (rest.startsWith("export const ")) {
      const stmt = readStatementEnd().trim();
      const m = /^export const\s+([A-Za-z0-9_$]+)(?:\s*:\s*([^=]+))?\s*=\s*([\s\S]+);?$/.exec(
        stmt,
      );
      if (m) {
        const name = m[1];
        let explicitType = m[2] ? m[2].trim() : "";
        if (!explicitType) {
          const rhs = m[3].trim();
          if (/^\/.*\/[a-z]*;?$/.test(rhs)) explicitType = "RegExp";
          else if (/^["'`]/.test(rhs)) explicitType = "string";
          else if (/^[0-9_.\s*+-]+;?$/.test(rhs)) explicitType = "number";
          else explicitType = "unknown";
        }
        out.push(`export declare const ${name}: ${explicitType};`);
      }
      continue;
    }

    // Skip non-exported top-level declarations cleanly
    if (rest.startsWith("function ") || rest.startsWith("async function ")) {
      let paren = 0;
      let angle = 0;
      let seenParen = false;
      let bodyStart = -1;
      let j = i;
      while (j < len) {
        const c = src[j];
        if (c === "'" || c === '"' || c === "`") {
          const q = c;
          j += 1;
          while (j < len) {
            if (src[j] === "\\") {
              j += 2;
              continue;
            }
            if (src[j] === q) {
              j += 1;
              break;
            }
            j += 1;
          }
          continue;
        }
        if (c === "=" && src[j + 1] === ">") {
          j += 2;
          continue;
        }
        if (c === "(") {
          paren += 1;
          seenParen = true;
        } else if (c === ")") {
          paren -= 1;
        } else if (c === "<" && paren === 0) {
          angle += 1;
        } else if (c === ">" && paren === 0 && angle > 0) {
          angle -= 1;
        } else if (c === "{" && paren === 0 && angle === 0 && seenParen) {
          let prev = j - 1;
          while (prev >= i && /\s/.test(src[prev])) prev -= 1;
          const prevCh = prev >= i ? src[prev] : "";
          if (prevCh === ":" || prevCh === "|" || prevCh === "&") {
            let td = 1;
            j += 1;
            while (j < len && td > 0) {
              if (src[j] === "{") td += 1;
              else if (src[j] === "}") td -= 1;
              j += 1;
            }
            continue;
          }
          bodyStart = j;
          break;
        }
        j += 1;
      }
      if (bodyStart < 0) break;
      i = bodyStart;
      readUntilBalanced("{", "}");
      continue;
    }

    if (rest.startsWith("interface ") || rest.startsWith("class ")) {
      const bracePos = src.indexOf("{", i);
      if (bracePos < 0) break;
      i = bracePos;
      readUntilBalanced("{", "}");
      continue;
    }

    // Fallback: advance past statement ending with ';'
    const before = i;
    readStatementEnd();
    if (i === before) {
      i += 1;
    }
  }

  return `${out.join("\n\n").trim()}\n`;
}

/**
 * Transforms an ESM module string (already type-stripped) into a CommonJS module body
 * suitable for bundling inside a self-contained UMD wrapper.
 */
function transformEsmToCjsModule(esmCode, moduleId) {
  const exportedNames = new Set();
  const dir = posix.dirname(moduleId);

  const resolveRel = (spec) => {
    const clean = spec.replace(/\.ts$/, ".js");
    return posix.normalize(posix.join(dir, clean));
  };

  let importCounter = 0;
  let code = esmCode;

  // 1. export * from "./foo.js";
  code = code.replace(
    /^export\s+\*\s+from\s+["']([^"']+)["']\s*;?/gm,
    (_m, spec) => `__exportStar(require("${resolveRel(spec)}"), exports);`,
  );

  // 2. import { ... } from "./foo.js";
  code = code.replace(
    /^import\s+\{([\s\S]*?)\}\s+from\s+["']([^"']+)["']\s*;?/gm,
    (_m, specs, spec) => {
      const parts = specs
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      if (parts.length === 0) {
        return "";
      }
      const modVar = `__m${importCounter++}`;
      const bindings = parts.map((p) => {
        const asMatch = /^([A-Za-z0-9_$]+)\s+as\s+([A-Za-z0-9_$]+)$/.exec(p);
        if (asMatch) {
          return `${asMatch[1]}: ${asMatch[2]}`;
        }
        return p;
      });
      return `const ${modVar} = require("${resolveRel(spec)}"); const { ${bindings.join(", ")} } = ${modVar};`;
    },
  );

  // 3. export { a, b as c };
  code = code.replace(/^export\s+\{([\s\S]*?)\}\s*;?/gm, (_m, specs) => {
    const parts = specs
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    return parts
      .map((p) => {
        const asMatch = /^([A-Za-z0-9_$]+)\s+as\s+([A-Za-z0-9_$]+)$/.exec(p);
        if (asMatch) {
          return `exports.${asMatch[2]} = ${asMatch[1]};`;
        }
        return `exports.${p} = ${p};`;
      })
      .join(" ");
  });

  // 4. export const / function / async function / class
  code = code.replace(/^export\s+const\s+([A-Za-z0-9_$]+)/gm, (_m, name) => {
    exportedNames.add(name);
    return `const ${name}`;
  });
  code = code.replace(
    /^export\s+(async\s+)?function\s+([A-Za-z0-9_$]+)/gm,
    (_m, asyncKw, name) => {
      exportedNames.add(name);
      return `${asyncKw || ""}function ${name}`;
    },
  );
  code = code.replace(/^export\s+class\s+([A-Za-z0-9_$]+)/gm, (_m, name) => {
    exportedNames.add(name);
    return `class ${name}`;
  });

  const tail = Array.from(exportedNames)
    .map((name) => `exports.${name} = ${name};`)
    .join("\n");

  return `${code}\n${tail}\n`;
}

function buildUmdBundle(entryModuleId, moduleIds, esmByModuleId, banner) {
  const registryEntries = [];
  for (const id of moduleIds) {
    const esm = esmByModuleId.get(id);
    if (!esm) {
      throw new Error(`Missing transpiled ESM module '${id}' for UMD bundle.`);
    }
    const cjsBody = transformEsmToCjsModule(esm, id);
    const compacted = stripCommentsAndCompact(cjsBody);
    registryEntries.push(`"${id}": function(require, exports) {\n${compacted}\n}`);
  }

  const umdSource = `/* ${banner} */
(function (root, factory) {
  if (typeof define === "function" && define.amd) {
    define([], factory);
  } else if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.OGSDK = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : typeof self !== "undefined" ? self : this, function () {
  "use strict";
  var __modules = {
${registryEntries.join(",\n")}
  };
  var __cache = {};
  function __exportStar(from, to) {
    if (!from) return;
    var keys = Object.keys(from);
    for (var i = 0; i < keys.length; i++) {
      var k = keys[i];
      if (k !== "default" && !Object.prototype.hasOwnProperty.call(to, k)) {
        to[k] = from[k];
      }
    }
  }
  function require(id) {
    if (__cache[id]) return __cache[id].exports;
    var fn = __modules[id];
    if (!fn) throw new Error("OGSDK UMD missing module: " + id);
    var mod = { exports: {} };
    __cache[id] = mod;
    fn(require, mod.exports);
    return mod.exports;
  }
  var api = require("${entryModuleId}");
  var bridge = typeof api.createGlobalOgsBridge === "function" ? api.createGlobalOgsBridge() : {};
  var out = Object.assign({}, api, bridge);
  return out;
});
`;

  // Verify UMD syntax parses cleanly in V8
  new vm.Script(umdSource, { filename: entryModuleId });
  return umdSource;
}

function verifyBuildOutputs(storeSafeFiles, allJsFiles) {
  const profilesJson = JSON.parse(
    readFileSync(resolve(REPO_ROOT, "sdks/profiles.json"), "utf-8"),
  );
  const forbidden = profilesJson.store_safe_forbidden_patterns.map((p) => p.toLowerCase());

  const violations = [];

  for (const file of storeSafeFiles) {
    const content = readFileSync(file, "utf-8").toLowerCase();
    for (const pat of forbidden) {
      if (content.includes(pat)) {
        violations.push(`${relative(WEB_ROOT, file)}: contains forbidden STORE_SAFE token '${pat}'`);
      }
    }
  }

  for (const file of allJsFiles) {
    const content = readFileSync(file, "utf-8");
    for (const token of CHROME_83_FORBIDDEN_TOKENS) {
      if (content.includes(token)) {
        violations.push(`${relative(WEB_ROOT, file)}: contains Chrome 83 incompatible API '${token}'`);
      }
    }
  }

  if (violations.length > 0) {
    console.error("OGSDK Web build verification FAILED:");
    for (const v of violations) {
      console.error(`  - ${v}`);
    }
    process.exit(1);
  }
}

function emitDeclarationsWithTsc(tsFiles) {
  const localTsc = resolve(WEB_ROOT, "node_modules/.bin/tsc");
  const tscBin =
    (process.env.OGSDK_TSC_BIN && existsSync(process.env.OGSDK_TSC_BIN)
      ? process.env.OGSDK_TSC_BIN
      : null) ??
    (existsSync(localTsc) ? localTsc : "tsc");
  const args = [
    "--declaration",
    "--emitDeclarationOnly",
    "--outDir",
    DIST_ESM_DIR,
    "--rootDir",
    SRC_DIR,
    "--target",
    "ES2022",
    "--lib",
    "ES2022,DOM",
    "--module",
    "ESNext",
    "--moduleResolution",
    "Bundler",
    "--allowImportingTsExtensions",
    "--rewriteRelativeImportExtensions",
    "--strict",
    "--skipLibCheck",
    "false",
    ...tsFiles,
  ];
  execFileSync(tscBin, args, { cwd: WEB_ROOT, stdio: "inherit" });
}

function main() {
  rmSync(DIST_DIR, { recursive: true, force: true });
  mkdirSync(DIST_ESM_DIR, { recursive: true });
  mkdirSync(DIST_UMD_DIR, { recursive: true });

  const tsFiles = walkFiles(SRC_DIR).filter((f) => f.endsWith(".ts"));
  const esmByModuleId = new Map();

  for (const fullPath of tsFiles) {
    const relTs = toPosix(relative(SRC_DIR, fullPath));
    const relJs = relTs.replace(/\.ts$/, ".js");
    const tsSource = readFileSync(fullPath, "utf-8");

    const esmOut = transpileToEsm(tsSource);

    writeOut(join(DIST_ESM_DIR, relJs), esmOut);
    esmByModuleId.set(relJs, esmOut);
  }

  // Emit strict, verified .d.ts declarations via real TypeScript compiler (skipLibCheck: false).
  emitDeclarationsWithTsc(tsFiles);

  // Emit top-level per-profile ESM entrypoints in dist/esm/
  const topLevelEntries = [
    ["store-safe", "./profiles/store-safe/index.js"],
    ["web-portal-miniapp", "./profiles/web-portal-miniapp/index.js"],
    ["index", "./profiles/web-portal-miniapp/index.js"],
  ];

  for (const [name, target] of topLevelEntries) {
    const reexport = `export * from "${target}";\n`;
    writeOut(join(DIST_ESM_DIR, `${name}.js`), reexport);
    writeOut(join(DIST_ESM_DIR, `${name}.d.ts`), reexport);
  }

  // Build strict STORE_SAFE UMD bundle (core + store-safe ONLY — 0 non-store modules)
  const coreModuleIds = Array.from(esmByModuleId.keys())
    .filter((id) => id.startsWith("core/"))
    .sort();
  const storeSafeModuleIds = [...coreModuleIds, "profiles/store-safe/index.js"];
  const storeSafeUmd = buildUmdBundle(
    "profiles/store-safe/index.js",
    storeSafeModuleIds,
    esmByModuleId,
    "@ogs-studio/ogsdk-web STORE_SAFE UMD (Chrome 83 compatible)",
  );
  writeOut(join(DIST_UMD_DIR, "ogsdk-store-safe.min.js"), storeSafeUmd);

  // Build WEB_PORTAL_MINIAPP UMD bundle (default ogsdk-web.min.js)
  const webModuleIds = [
    ...coreModuleIds,
    "profiles/direct-apk.js",
    "profiles/shared-non-store.js",
    "profiles/web-portal-miniapp/index.js",
  ];
  const webUmd = buildUmdBundle(
    "profiles/web-portal-miniapp/index.js",
    webModuleIds,
    esmByModuleId,
    "@ogs-studio/ogsdk-web WEB_PORTAL_MINIAPP UMD (Chrome 83 compatible)",
  );
  writeOut(join(DIST_UMD_DIR, "ogsdk-web.min.js"), webUmd);

  // Post-build STORE_SAFE forbidden token & Chrome 83 audit
  const storeSafeArtifacts = [
    ...walkFiles(join(DIST_ESM_DIR, "core")),
    ...walkFiles(join(DIST_ESM_DIR, "profiles/store-safe")),
    join(DIST_ESM_DIR, "store-safe.js"),
    join(DIST_ESM_DIR, "store-safe.d.ts"),
    join(DIST_UMD_DIR, "ogsdk-store-safe.min.js"),
  ];
  const allJsArtifacts = walkFiles(DIST_DIR).filter((f) => f.endsWith(".js"));
  verifyBuildOutputs(storeSafeArtifacts, allJsArtifacts);

  console.log(
    `Built @ogs-studio/ogsdk-web: ${tsFiles.length} ESM modules + .d.ts, ${topLevelEntries.length} top-level entrypoints, ` +
      `2 UMD bundles (ogsdk-store-safe.min.js: ${storeSafeUmd.length}B, ogsdk-web.min.js: ${webUmd.length}B), ` +
      `STORE_SAFE audit: 0 violations.`,
  );
}

main();
