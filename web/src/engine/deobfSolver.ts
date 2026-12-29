/**
 * BloodDog Safe Offline Static Expression & De-obfuscation Solver
 * ZERO eval(), ZERO Function(), 100% pure deterministic parser & symbolic evaluator.
 *
 * Solves real-world Invoke-Obfuscation / PowerShell / JS / Python static obfuscation:
 * - Safe recursive-descent arithmetic & bitwise evaluator (+, -, *, /, %, -bxor/^, -band/&, -bor/|)
 * - Windows standard environment variable char-indexing ($env:ComSpec[4,15,25]-join'', $PSHome[...], $ShellId[...])
 * - String & char-array indexing, slicing, and reversal ('abc'[2,0,1]-join'', [Array]::Reverse)
 * - PowerShell .Replace('a','b'), -replace, -join, -split + [char]/[int]/[convert]::ToInt16(..., base)
 * - [System.Text.Encoding]::UTF8/ASCII/Unicode.GetString([byte[]](...))
 * - Multi-byte & single-byte XOR loop solver (PowerShell -bxor, Python list comp, JS .map)
 */

export interface SolverStep {
  technique: string;
  description: string;
  output: string;
}

/* ============================================================================
   1. Safe Recursive-Descent Numeric & Bitwise Arithmetic Evaluator (NO eval!)
   ============================================================================ */

export function safeEvalIntExpr(expr: string): number | null {
  // Normalize PowerShell bitwise operators to C-style tokens
  const normalized = expr
    .replace(/-bxor\b/gi, '^')
    .replace(/-band\b/gi, '&')
    .replace(/-bor\b/gi, '|')
    .replace(/-shl\b/gi, '<<')
    .replace(/-shr\b/gi, '>>')
    .trim();

  if (!normalized || normalized.length > 200) return null;
  // Strictly allow only numbers (dec/hex/bin), parens, whitespace, and arithmetic/bitwise ops
  if (!/^[0-9a-fA-FxXbB+\-*/%^&|<>()\s]+$/.test(normalized)) return null;

  const tokens: string[] = [];
  const tokRe = /0x[0-9a-fA-F]+|0b[01]+|\d+|<<|>>|[+\-*/%^&|()]/g;
  let m: RegExpExecArray | null;
  let consumed = 0;
  while ((m = tokRe.exec(normalized)) !== null) {
    const gap = normalized.slice(consumed, m.index);
    if (gap.trim().length > 0) return null;
    tokens.push(m[0]);
    consumed = m.index + m[0].length;
  }
  if (normalized.slice(consumed).trim().length > 0 || tokens.length === 0) return null;

  let pos = 0;
  const peek = () => tokens[pos];
  const next = () => tokens[pos++];

  const parseOr = (): number => {
    let left = parseXor();
    while (peek() === '|') {
      next();
      left = (left | parseXor()) | 0;
    }
    return left;
  };
  const parseXor = (): number => {
    let left = parseAnd();
    while (peek() === '^') {
      next();
      left = (left ^ parseAnd()) | 0;
    }
    return left;
  };
  const parseAnd = (): number => {
    let left = parseShift();
    while (peek() === '&') {
      next();
      left = (left & parseShift()) | 0;
    }
    return left;
  };
  const parseShift = (): number => {
    let left = parseAddSub();
    while (peek() === '<<' || peek() === '>>') {
      const op = next();
      const right = parseAddSub();
      left = op === '<<' ? left << right : left >> right;
    }
    return left;
  };
  const parseAddSub = (): number => {
    let left = parseMulDiv();
    while (peek() === '+' || peek() === '-') {
      const op = next();
      const right = parseMulDiv();
      left = op === '+' ? left + right : left - right;
    }
    return left;
  };
  const parseMulDiv = (): number => {
    let left = parseUnary();
    while (peek() === '*' || peek() === '/' || peek() === '%') {
      const op = next();
      const right = parseUnary();
      if ((op === '/' || op === '%') && right === 0) throw new Error('div0');
      left = op === '*' ? left * right : op === '/' ? Math.trunc(left / right) : left % right;
    }
    return left;
  };
  const parseUnary = (): number => {
    if (peek() === '+') {
      next();
      return parseUnary();
    }
    if (peek() === '-') {
      next();
      return -parseUnary();
    }
    return parsePrimary();
  };
  const parsePrimary = (): number => {
    const t = peek();
    if (!t) throw new Error('eof');
    if (t === '(') {
      next();
      const val = parseOr();
      if (next() !== ')') throw new Error('paren');
      return val;
    }
    next();
    if (/^0x/i.test(t)) return parseInt(t.slice(2), 16);
    if (/^0b/i.test(t)) return parseInt(t.slice(2), 2);
    if (/^\d+$/.test(t)) return parseInt(t, 10);
    throw new Error('badtok');
  };

  try {
    const val = parseOr();
    if (pos !== tokens.length || !Number.isFinite(val)) return null;
    return val;
  } catch {
    return null;
  }
}

/* ============================================================================
   2. Known Standard Windows / PowerShell Environment Variable Constants
   (Used heavily by Invoke-Obfuscation to synthesize 'iex' / 'powershell' without letters)
   ============================================================================ */

const KNOWN_WIN_VARS: Record<string, string> = {
  'env:comspec': 'C:\\Windows\\system32\\cmd.exe',
  'env:windir': 'C:\\Windows',
  'env:systemroot': 'C:\\Windows',
  'env:public': 'C:\\Users\\Public',
  'env:programfiles': 'C:\\Program Files',
  'env:systemdrive': 'C:',
  'env:allusersprofile': 'C:\\ProgramData',
  'env:programdata': 'C:\\ProgramData',
  'env:pathtext': '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC',
  'env:pathext': '.COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC',
  pshome: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0',
  shellid: 'Microsoft.PowerShell',
};

function indexStringByList(source: string, indexExpr: string): string | null {
  const parts = indexExpr.split(',').map((s) => s.trim()).filter(Boolean);
  if (parts.length === 0) return null;
  let out = '';
  for (const p of parts) {
    // Support range notation e.g. 5..0 or -1..-5
    const rangeMatch = p.match(/^(-?\d+)\.\.(-?\d+)$/);
    if (rangeMatch) {
      const start = parseInt(rangeMatch[1], 10);
      const end = parseInt(rangeMatch[2], 10);
      const step = start <= end ? 1 : -1;
      for (let i = start; step > 0 ? i <= end : i >= end; i += step) {
        const idx = i < 0 ? source.length + i : i;
        if (idx < 0 || idx >= source.length) return null;
        out += source[idx];
      }
      continue;
    }
    const n = safeEvalIntExpr(p);
    if (n === null) return null;
    const idx = n < 0 ? source.length + n : n;
    if (idx < 0 || idx >= source.length) return null;
    out += source[idx];
  }
  return out;
}

/* ============================================================================
   3. Safe Static Expression Solver Pipeline (Single Step per Invocation)
   ============================================================================ */

export function runStaticSolverStep(input: string): SolverStep | null {
  const current = input;

  // 1. Windows Env / PowerShell built-in var char-indexing:
  //    e.g. $env:ComSpec[4,15,25]-join'' or ${env:Public}[13] or $ShellId[1]+$ShellId[13]+'x'
  const envIdxRe =
    /\$\{?((?:env:)?[A-Za-z_][A-Za-z0-9_]*)\}?\s*\[\s*([0-9a-fA-FxX+\-*/,.()\s]+)\s*\](?:\s*-join\s*['"]([^'"]*)['"])?/gi;
  if (envIdxRe.test(current)) {
    let resolvedCount = 0;
    const next = current.replace(envIdxRe, (full, varName: string, indices: string, joinDelim?: string) => {
      const val = KNOWN_WIN_VARS[varName.toLowerCase()];
      if (!val) return full;
      const chars = indexStringByList(val, indices);
      if (chars === null) return full;
      resolvedCount++;
      const joined = joinDelim ? chars.split('').join(joinDelim) : chars;
      return `'${joined}'`;
    });
    if (resolvedCount > 0 && next !== current) {
      return {
        technique: '静态求解器：Windows 环境变量下标拼字还原',
        description: `解析了 ${resolvedCount} 处 $env:ComSpec / $PSHome / $ShellId 下标切片表达式`,
        output: next,
      };
    }
  }

  // 2. String literal indexing / reversal: 'abcdef'[5,4,3,2,1,0] -join '' or 'abc'[-1..-3] -join ''
  const strSliceRe =
    /['"]([^'"]{2,400})['"]\s*\[\s*([0-9+\-,.()\s]+)\s*\](?:\s*-join\s*['"]([^'"]*)['"])?/gi;
  if (strSliceRe.test(current)) {
    let count = 0;
    const next = current.replace(strSliceRe, (full, lit: string, indices: string, delim?: string) => {
      const res = indexStringByList(lit, indices);
      if (res === null) return full;
      count++;
      return `'${delim ? res.split('').join(delim) : res}'`;
    });
    if (count > 0 && next !== current) {
      return {
        technique: '静态求解器：字符串下标切片/倒序重组',
        description: `静态求值了 ${count} 处字符串下标重排表达式`,
        output: next,
      };
    }
  }

  // 3. PowerShell .Replace('old','new') & -replace / -creplace chains on string literals
  const dotReplaceRe = /\(?\s*(['"])([^'"]{3,2000})\1\s*\)?((?:\s*\.\s*Replace\s*\(\s*['"][^'"]*['"]\s*,\s*['"][^'"]*['"]\s*\))+)/gi;
  if (dotReplaceRe.test(current)) {
    let count = 0;
    const next = current.replace(dotReplaceRe, (_full, _q: string, base: string, chain: string) => {
      let acc = base;
      const callRe = /\.\s*Replace\s*\(\s*['"]([^'"]*)['"]\s*,\s*['"]([^'"]*)['"]\s*\)/gi;
      let cm: RegExpExecArray | null;
      while ((cm = callRe.exec(chain)) !== null) {
        if (cm[1].length > 0) acc = acc.split(cm[1]).join(cm[2]);
      }
      count++;
      return `'${acc}'`;
    });
    if (count > 0 && next !== current) {
      return {
        technique: '静态求解器：.Replace() 替换链静态求值',
        description: `静态展开了 ${count} 组字符串 .Replace() 去噪链`,
        output: next,
      };
    }
  }

  const psDashReplaceRe = /\(?\s*(['"])([^'"]{3,2000})\1\s*-c?replace\s*['"]([^'"]{1,80})['"]\s*,\s*['"]([^'"]{0,80})['"]\s*\)?/gi;
  if (psDashReplaceRe.test(current)) {
    let count = 0;
    const next = current.replace(psDashReplaceRe, (full, _q: string, base: string, pat: string, rep: string) => {
      try {
        const re = new RegExp(pat, 'gi');
        const res = base.replace(re, rep);
        count++;
        return `'${res}'`;
      } catch {
        return full;
      }
    });
    if (count > 0 && next !== current) {
      return {
        technique: '静态求解器：PowerShell -replace 静态替换求值',
        description: `展开了 ${count} 处 -replace 混淆替换表达式`,
        output: next,
      };
    }
  }

  // 4. Arithmetic [char](expr) / [char]0xXX / chr(expr) / String.fromCharCode(expr, ...)
  const singleCharExprRe =
    /(?:\[char\]|chr)\s*\(\s*([^()]{1,64})\s*\)|\[char\]\s*(0x[0-9a-fA-F]{2}|\d{2,3})\b/gi;
  if (/(?:\[char\]|chr)\s*\([^)]*[+\-*/^]|(?:\[char\]|chr)\s*\([^)]*-b(?:xor|and|or)|(?:\[char\]\s*(?:0x[0-9a-fA-F]{2}|\d{2,3})\s*\+\s*\[char\])/i.test(current)) {
    let count = 0;
    const next = current.replace(singleCharExprRe, (full, expr1?: string, expr2?: string) => {
      const n = safeEvalIntExpr(expr1 ?? expr2 ?? '');
      if (n !== null && n >= 9 && n <= 126) {
        count++;
        return `'${String.fromCharCode(n)}'`;
      }
      return full;
    });
    if (count >= 2 && next !== current) {
      return {
        technique: '静态求解器：算术字符码求值 ([char]/chr)',
        description: `安全求解了 ${count} 个算术/位运算字符编码表达式`,
        output: next,
      };
    }
  }

  // 5. Invoke-Obfuscation Delimiter Split + Base Conversion (Dec / Octal / Hex / Binary)
  //    e.g. ("104z116z116z112" -split 'z' | % { [char][int]$_ }) -join ''
  //    or   ("150x164x164x160" -split 'x' | % { [char][convert]::ToInt16($_, 8) }) -join ''
  const splitPipeRe =
    /\(?\s*['"]([0-9a-fA-F]+(?:[^0-9a-fA-F'"]{1,3}[0-9a-fA-F]+){5,})['"]\s*(?:-split|\.Split\()\s*['"]([^'"]{1,4})['"]\)?\s*\|[^{]*\{[^}]*(?:ToInt(?:16|32)\s*\(\s*\$_\s*,\s*(2|8|10|16)\s*\)|\[char\])[^}]*\}\s*\)?(?:\s*-join\s*['"]['"])?/i;
  const spm = current.match(splitPipeRe);
  if (spm) {
    const rawList = spm[1];
    const delim = spm[2];
    const explicitBaseM = spm[0].match(/ToInt(?:16|32)\s*\(\s*\$_\s*,\s*(2|8|10|16)\s*\)/i);
    const explicitBase = explicitBaseM ? parseInt(explicitBaseM[1], 10) : 0;
    const parts = rawList.split(delim).filter(Boolean);
    if (parts.length >= 6) {
      const candidateBases = explicitBase ? [explicitBase] : [10, 16, 8, 2];
      for (const base of candidateBases) {
        const nums = parts.map((p) => parseInt(p, base));
        if (nums.every((n) => Number.isFinite(n) && ((n >= 32 && n <= 126) || n === 9 || n === 10 || n === 13))) {
          const decoded = String.fromCharCode(...nums);
          const replaced =
            spm[0].trim() === current.trim()
              ? decoded
              : current.replace(spm[0], decoded);
          return {
            technique: `静态求解器：分隔符拆分 + ${base} 进制字符管道还原`,
            description: `解析了 Invoke-Obfuscation ${base} 进制分隔符字符流（共 ${nums.length} 字符）`,
            output: replaced,
          };
        }
      }
    }
  }

  // 6. [System.Text.Encoding]::UTF8/ASCII/Unicode.GetString(([byte[]](...))) or ('a','b','c') -join ''
  const encGetStrRe =
    /\[(?:System\.Text\.)?Encoding\]::(UTF8|ASCII|Unicode|Default)\.GetString\s*\(\s*\(?\s*(?:\[byte\[\]\])?\s*\(?\s*([0-9a-fA-FxX,\s+\-*^]+)\s*\)?\s*\)?\s*\)/i;
  const em = current.match(encGetStrRe);
  if (em) {
    const encName = em[1].toLowerCase();
    const nums = em[2]
      .split(',')
      .map((s) => safeEvalIntExpr(s))
      .filter((n): n is number => n !== null && n >= 0 && n <= 255);
    if (nums.length >= 6) {
      const bytes = new Uint8Array(nums);
      const decoded =
        encName === 'unicode'
          ? new TextDecoder('utf-16le', { fatal: false }).decode(bytes)
          : new TextDecoder('utf-8', { fatal: false }).decode(bytes);
      return {
        technique: `静态求解器：Encoding::${em[1]}.GetString 字节数组还原`,
        description: `将 ${nums.length} 字节静态编码数组还原为明文`,
        output: decoded,
      };
    }
  }

  // 7. String array join: ('ht','tp://','1.2.3.4') -join ''  OR  -join ('a','b','c')
  const arrJoinRe = /\(\s*(['"][^'"]*['"](?:\s*,\s*['"][^'"]*['"]){2,})\s*\)\s*-join\s*['"]([^'"]*)['"]/gi;
  if (arrJoinRe.test(current)) {
    let count = 0;
    const next = current.replace(arrJoinRe, (_full, items: string, delim: string) => {
      const strs = Array.from(items.matchAll(/['"]([^'"]*)['"]/g)).map((x) => x[1]);
      count++;
      return `'${strs.join(delim)}'`;
    });
    if (count > 0 && next !== current) {
      return {
        technique: '静态求解器：数组 -join 拼接求值',
        description: `合并了 ${count} 组字符串数组 -join 表达式`,
        output: next,
      };
    }
  }

  // 8. [Array]::Reverse(...) on literal char array or string
  const arrRevMatch = current.match(
    /\$[A-Za-z_]\w*\s*=\s*['"]([^'"]{10,1500})['"]\.ToCharArray\(\)[^;]*;\s*\[Array\]::Reverse\(/i,
  );
  if (arrRevMatch) {
    const rev = arrRevMatch[1].split('').reverse().join('');
    return {
      technique: '静态求解器：[Array]::Reverse 字符串倒序还原',
      description: '识别 ToCharArray() + [Array]::Reverse() 倒序模式并还原明文',
      output: rev,
    };
  }

  // 9. Static Multi-Byte & Single-Byte XOR Loop Solver (PowerShell / Python / JS)
  //    Matches explicit numeric byte array + explicit XOR key (int or byte array or string key)
  const arrAll = Array.from(
    current.matchAll(/(?:\[byte\[\]\]\s*\(|bytes\s*\(\s*\[|new\s+Uint8Array\s*\(\s*\[|=\s*\[|=\s*\()\s*([0-9a-fA-FxX,\s]{12,})\s*[\])]/g),
  );
  const xorIndicator = /(?:-bxor|\^)\s*(?:(0x[0-9a-fA-F]+|\d+)|\$?[A-Za-z_]\w*\s*\[\s*[^\]]*%\s*[^\]]+\])/i.exec(current);
  if (arrAll.length > 0 && xorIndicator) {
    // Pick the longest byte array as the ciphertext payload
    let cipherBytes: number[] = [];
    for (const am of arrAll) {
      const parsed = am[1]
        .split(',')
        .map((s) => safeEvalIntExpr(s))
        .filter((n): n is number => n !== null && n >= 0 && n <= 255);
      if (parsed.length > cipherBytes.length) cipherBytes = parsed;
    }

    if (cipherBytes.length >= 8) {
      let keyBytes: number[] = [];
      if (xorIndicator[1]) {
        const k = safeEvalIntExpr(xorIndicator[1]);
        if (k !== null && k >= 1 && k <= 255) keyBytes = [k];
      } else {
        // Look for an explicit key string or key byte array defined earlier (e.g. $k = "secret" or k = [0x12, 0x34])
        const keyStrM = current.match(/(?:\$?k(?:ey)?)\s*=\s*(?:b?['"]([^'"]{2,32})['"])/i);
        const keyArrM = current.match(/(?:\$?k(?:ey)?)\s*=\s*(?:\[byte\[\]\]\s*\(|\[|\()\s*([0-9a-fA-FxX,\s]{3,80})\s*[\])]/i);
        if (keyStrM) {
          keyBytes = Array.from(keyStrM[1], (c) => c.charCodeAt(0) & 0xff);
        } else if (keyArrM) {
          keyBytes = keyArrM[1]
            .split(',')
            .map((s) => safeEvalIntExpr(s))
            .filter((n): n is number => n !== null && n >= 0 && n <= 255);
        }
      }

      if (keyBytes.length > 0) {
        const plain = new Uint8Array(cipherBytes.length);
        let printable = 0;
        for (let i = 0; i < cipherBytes.length; i++) {
          const b = cipherBytes[i] ^ keyBytes[i % keyBytes.length];
          plain[i] = b;
          if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) printable++;
        }
        if (printable / plain.length >= 0.8) {
          const text = new TextDecoder('utf-8', { fatal: false }).decode(plain);
          const keyLabel =
            keyBytes.length === 1
              ? `0x${keyBytes[0].toString(16).toUpperCase()}`
              : `${keyBytes.length} 字节密钥 [${keyBytes.map((b) => '0x' + b.toString(16)).join(', ')}]`;
          return {
            technique: '静态求解器：XOR 循环解密求值',
            description: `提取数组与 ${keyLabel}，离线静态求解出 ${plain.length} 字节明文`,
            output: text,
          };
        }
      }
    }
  }

  return null;
}
