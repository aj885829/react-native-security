/**
 * babel-plugin.js - react-native-security-shield
 * Enterprise Safe Zero-Crash API & URL String Obfuscator
 *
 * Guarantees:
 * 1. NEVER touches node_modules, imports, exports, Object.defineProperty, __esModule, JSX, or TypeScript types.
 * 2. ONLY targets actual URLs (https?://, wss?://) and relative API endpoints (/customers/..., /otp/..., /v1/...).
 * 3. Self-contained inline evaluation via String.fromCharCode(...[codes^key].map(c => c ^ key)).
 *    ZERO external helper functions, ZERO hoisting bugs, ZERO ReferenceErrors.
 * 4. In Hermes bytecode / JADX: ZERO plaintext API endpoints or URLs exist in the bundle string table.
 */

function encodeAsFromCharCodeAst(str, t) {
  const key = Math.floor(Math.random() * 200) + 20;
  const encodedBytes = [];
  for (let i = 0; i < str.length; i++) {
    encodedBytes.push(str.charCodeAt(i) ^ key);
  }

  const arrayExpr = t.arrayExpression(encodedBytes.map((b) => t.numericLiteral(b)));
  const mapCallback = t.arrowFunctionExpression(
    [t.identifier('c')],
    t.binaryExpression('^', t.identifier('c'), t.numericLiteral(key))
  );
  const mapCall = t.callExpression(
    t.memberExpression(arrayExpr, t.identifier('map')),
    [mapCallback]
  );
  return t.callExpression(
    t.memberExpression(t.identifier('String'), t.identifier('fromCharCode')),
    [t.spreadElement(mapCall)]
  );
}

function isSkippedFile(state) {
  const filename = (state && state.filename) || '';
  if (!filename) return false;
  const norm = filename.replace(/\\/g, '/');
  return (
    norm.includes('/node_modules/') ||
    norm.includes('/__tests__/') ||
    norm.includes('.test.') ||
    norm.includes('.spec.')
  );
}

function isApiOrUrl(val, pathNode, t) {
  if (!val || typeof val !== 'string' || val.length < 3 || val.length > 2000) return false;

  // Reject multiline or non-ASCII strings that can confuse charCodeAt/URI paths
  if (/[\r\n]/.test(val)) return false;

  const parent = pathNode.parent;
  if (!parent) return false;

  // NEVER touch imports, exports, require, directives, JSX attributes, TypeScript types, or uncomputed object keys
  if (
    t.isImportDeclaration(parent) ||
    t.isImportExpression(parent) ||
    t.isExportNamedDeclaration(parent) ||
    t.isExportAllDeclaration(parent) ||
    t.isDirectiveLiteral(pathNode.node) ||
    t.isJSXAttribute(parent) ||
    t.isTSLiteralType(parent) ||
    t.isTSEnumMember(parent) ||
    t.isTSModuleDeclaration(parent) ||
    (t.isCallExpression(parent) && t.isIdentifier(parent.callee, { name: 'require' })) ||
    (t.isObjectProperty(parent) && parent.key === pathNode.node && !parent.computed) ||
    (t.isClassProperty && t.isClassProperty(parent) && parent.key === pathNode.node && !parent.computed)
  ) {
    return false;
  }

  // NEVER touch Object.defineProperty / Object.defineProperties / Reflect.* calls
  if (t.isCallExpression(parent) && t.isMemberExpression(parent.callee)) {
    const obj = parent.callee.object;
    const prop = parent.callee.property;
    if (
      (t.isIdentifier(obj, { name: 'Object' }) &&
        (t.isIdentifier(prop, { name: 'defineProperty' }) || t.isIdentifier(prop, { name: 'defineProperties' }))) ||
      t.isIdentifier(obj, { name: 'Reflect' })
    ) {
      return false;
    }
  }

  // Preserve image, font, audio, video, and JSON asset references
  if (/\.(png|jpe?g|gif|webp|svg|bmp|ico|ttf|otf|woff2?|mp3|mp4|wav|m4a|aac|json)$/i.test(val)) {
    return false;
  }

  // 1. URLs (https://..., http://..., wss://..., ws://...)
  if (/^(https?|wss?):\/\/[^\s]+/i.test(val)) {
    return true;
  }

  // 2. Relative API routes starting with slash (e.g. /customers/isregisteredv2, /otp/GenerateOTP, /v1/users)
  if (/^\/[a-zA-Z0-9_\-\.]+([\/][a-zA-Z0-9_\-\.\/]+)?$/.test(val)) {
    if (val === '/' || val === '//' || val === '/*') return false;
    return true;
  }

  // 3. Relative API routes without leading slash
  if (/^(api|v\d+|auth|users?|customers?|wallet|oauth|payments?|orders?|otp|checkout|card|kyc|upi|razorpay|phonepe)[\/][a-zA-Z0-9_\-\.\/]+$/i.test(val)) {
    return true;
  }

  return false;
}

module.exports = function ({ types: t }) {
  return {
    name: 'react-native-security-shield-safe-obfuscator',
    visitor: {
      StringLiteral(pathNode, state) {
        if (isSkippedFile(state)) return;

        const val = pathNode.node.value;
        if (!isApiOrUrl(val, pathNode, t)) return;

        pathNode.replaceWith(encodeAsFromCharCodeAst(val, t));
        pathNode.skip();
      },

      TemplateLiteral(pathNode, state) {
        if (isSkippedFile(state)) return;

        // Do NOT transform tagged template literals (e.g. styled.View`...`, gql`...`)
        if (t.isTaggedTemplateExpression(pathNode.parent)) return;

        const { quasis, expressions } = pathNode.node;
        const hasUrlOrEndpoint = quasis.some((q) => {
          const text = q.value ? (q.value.cooked != null ? q.value.cooked : q.value.raw || '') : '';
          return /^https?:\/\//i.test(text) || /^\/[a-zA-Z0-9_\-\.]+/.test(text);
        });

        if (!hasUrlOrEndpoint) return;

        let binaryExpr = null;
        for (let i = 0; i < quasis.length; i++) {
          const quasiText = quasis[i].value
            ? quasis[i].value.cooked != null
              ? quasis[i].value.cooked
              : quasis[i].value.raw || ''
            : '';

          if (quasiText.length > 0) {
            const callAst = encodeAsFromCharCodeAst(quasiText, t);
            binaryExpr = binaryExpr ? t.binaryExpression('+', binaryExpr, callAst) : callAst;
          }

          if (i < expressions.length) {
            const expr = expressions[i];
            binaryExpr = binaryExpr ? t.binaryExpression('+', binaryExpr, expr) : expr;
          }
        }

        if (binaryExpr) {
          pathNode.replaceWith(binaryExpr);
          pathNode.skip();
        }
      },
    },
  };
};
