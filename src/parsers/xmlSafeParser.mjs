/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Zero-dependency, XXE-hardened XML Parser for ISO 20022 `pacs.008` CBPR+
 * and UNODC `goAML 5.x` / FinCEN `EFilingBatchXML` SAR filings.
 */

const MAX_XML_BYTES = 2 * 1024 * 1024;
const XXE_FORBIDDEN_RE = /<!\s*(DOCTYPE|ENTITY)\b|\b(SYSTEM|PUBLIC)\s+["']/i;

function decodeXmlEntities(raw) {
  return String(raw)
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(Number(dec)))
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&amp;/g, '&');
}

function stripNamespace(tagName) {
  const idx = tagName.indexOf(':');
  return idx >= 0 ? tagName.slice(idx + 1) : tagName;
}

/**
 * Parse well-formed XML into a lightweight DOM tree while strictly blocking
 * XXE/DTD declarations, mismatched tags, unclosed elements, and malformed syntax.
 */
export function parseXmlSafe(xmlInput) {
  if (typeof xmlInput !== 'string') {
    return { ok: false, error: 'XML_INPUT_NOT_STRING', root: null };
  }
  const xml = xmlInput.trim();
  if (xml.length === 0) {
    return { ok: false, error: 'XML_EMPTY', root: null };
  }
  if (Buffer.byteLength(xml, 'utf8') > MAX_XML_BYTES) {
    return { ok: false, error: 'XML_EXCEEDS_2MB_LIMIT', root: null };
  }
  if (XXE_FORBIDDEN_RE.test(xml)) {
    return { ok: false, error: 'XML_XXE_OR_DTD_FORBIDDEN', root: null };
  }

  // Strip optional UTF-8 BOM, XML declaration <?xml ... ?>, and comments <!-- ... -->
  const cleaned = xml
    .replace(/^\uFEFF/, '')
    .replace(/<\?xml[\s\S]*?\?>/gi, '')
    .replace(/<!--[\s\S]*?-->/g, '')
    .trim();

  if (!cleaned.startsWith('<')) {
    return { ok: false, error: 'XML_MALFORMED_LEADING_TEXT', root: null };
  }

  const stack = [];
  let root = null;
  let pos = 0;
  const len = cleaned.length;

  while (pos < len) {
    const lt = cleaned.indexOf('<', pos);
    if (lt < 0) {
      const trailing = cleaned.slice(pos).trim();
      if (trailing.length > 0) {
        return { ok: false, error: 'XML_TRAILING_GARBAGE', root: null };
      }
      break;
    }
    if (lt > pos) {
      const text = cleaned.slice(pos, lt);
      if (stack.length === 0) {
        if (text.trim().length > 0) {
          return { ok: false, error: 'XML_TEXT_OUTSIDE_ROOT', root: null };
        }
      } else {
        stack[stack.length - 1].text += decodeXmlEntities(text);
      }
    }

    // CDATA section
    if (cleaned.startsWith('<![CDATA[', lt)) {
      const endCdata = cleaned.indexOf(']]>', lt + 9);
      if (endCdata < 0 || stack.length === 0) {
        return { ok: false, error: 'XML_UNCLOSED_CDATA', root: null };
      }
      stack[stack.length - 1].text += cleaned.slice(lt + 9, endCdata);
      pos = endCdata + 3;
      continue;
    }

    const gt = cleaned.indexOf('>', lt + 1);
    if (gt < 0) {
      return { ok: false, error: 'XML_UNCLOSED_TAG', root: null };
    }
    const rawTag = cleaned.slice(lt + 1, gt).trim();
    if (!rawTag) {
      return { ok: false, error: 'XML_EMPTY_TAG', root: null };
    }

    if (rawTag.startsWith('/')) {
      const closeName = stripNamespace(rawTag.slice(1).trim());
      if (stack.length === 0) {
        return { ok: false, error: `XML_UNEXPECTED_CLOSING_TAG:${closeName}`, root: null };
      }
      const openNode = stack.pop();
      if (openNode.name !== closeName) {
        return {
          ok: false,
          error: `XML_MISMATCHED_TAG:expected_${openNode.name}_got_${closeName}`,
          root: null,
        };
      }
      openNode.text = openNode.text.trim();
    } else {
      const selfClosing = rawTag.endsWith('/');
      const body = selfClosing ? rawTag.slice(0, -1).trim() : rawTag;
      const spaceIdx = body.search(/\s/);
      const fullName = spaceIdx >= 0 ? body.slice(0, spaceIdx) : body;
      if (!/^[A-Za-z_][A-Za-z0-9._:-]*$/.test(fullName)) {
        return { ok: false, error: `XML_INVALID_TAG_NAME:${fullName}`, root: null };
      }
      const name = stripNamespace(fullName);
      const attrs = {};
      if (spaceIdx >= 0) {
        const attrStr = body.slice(spaceIdx + 1);
        const attrRx = /([A-Za-z_][A-Za-z0-9._:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
        let m;
        while ((m = attrRx.exec(attrStr)) !== null) {
          attrs[m[1]] = decodeXmlEntities(m[2] ?? m[3] ?? '');
        }
      }
      const node = { name, fullName, attrs, text: '', children: [] };
      if (stack.length > 0) {
        stack[stack.length - 1].children.push(node);
      } else {
        if (root !== null) {
          return { ok: false, error: 'XML_MULTIPLE_ROOT_ELEMENTS', root: null };
        }
        root = node;
      }
      if (!selfClosing) {
        stack.push(node);
      }
    }
    pos = gt + 1;
  }

  if (stack.length > 0) {
    return { ok: false, error: `XML_UNCLOSED_ELEMENT:${stack[stack.length - 1].name}`, root: null };
  }
  if (!root) {
    return { ok: false, error: 'XML_NO_ROOT_ELEMENT', root: null };
  }
  return { ok: true, error: null, root };
}

export function findFirstDescendant(node, tagName) {
  if (!node) return null;
  if (node.name === tagName) return node;
  for (const child of node.children ?? []) {
    const found = findFirstDescendant(child, tagName);
    if (found) return found;
  }
  return null;
}

export function findAllDescendants(node, tagName, out = []) {
  if (!node) return out;
  if (node.name === tagName) out.push(node);
  for (const child of node.children ?? []) {
    findAllDescendants(child, tagName, out);
  }
  return out;
}

/**
 * Parse a real ISO 20022 `pacs.008` XML document into normalized CBPR+ fields.
 */
export function parseIso20022Pacs008Xml(xmlStr) {
  const parsed = parseXmlSafe(xmlStr);
  if (!parsed.ok) {
    return { ok: false, error: parsed.error, data: null };
  }
  const tx = findFirstDescendant(parsed.root, 'CdtTrfTxInf');
  if (!tx) {
    return { ok: false, error: 'ISO20022_MISSING_CDTTRFTXINF', data: null };
  }
  const pmtId = findFirstDescendant(tx, 'PmtId');
  const dbtr = findFirstDescendant(tx, 'Dbtr');
  const cdtr = findFirstDescendant(tx, 'Cdtr');
  const ultmtDbtr = findFirstDescendant(tx, 'UltmtDbtr');
  const ultmtCdtr = findFirstDescendant(tx, 'UltmtCdtr');
  const pstlAdr = findFirstDescendant(dbtr, 'PstlAdr') ?? findFirstDescendant(tx, 'PstlAdr');
  const rmtInfNode = findFirstDescendant(tx, 'RmtInf');
  const rmtParts = rmtInfNode
    ? findAllDescendants(rmtInfNode, 'Ustrd').map((n) => n.text).filter(Boolean)
    : [];

  return {
    ok: true,
    error: null,
    data: {
      uetr: findFirstDescendant(pmtId, 'UETR')?.text ?? '',
      debtorName: findFirstDescendant(dbtr, 'Nm')?.text ?? '',
      creditorName: findFirstDescendant(cdtr, 'Nm')?.text ?? '',
      debtorLei: findFirstDescendant(dbtr, 'LEI')?.text ?? '',
      creditorLei: findFirstDescendant(cdtr, 'LEI')?.text ?? '',
      structuredPstlAdr: {
        streetName: findFirstDescendant(pstlAdr, 'StrtNm')?.text ?? undefined,
        postCode: findFirstDescendant(pstlAdr, 'PstCd')?.text ?? undefined,
        townName: findFirstDescendant(pstlAdr, 'TwnNm')?.text ?? '',
        country: findFirstDescendant(pstlAdr, 'Ctry')?.text ?? '',
      },
      ultmtDbtr: findFirstDescendant(ultmtDbtr, 'Nm')?.text || null,
      ultmtCdtr: findFirstDescendant(ultmtCdtr, 'Nm')?.text || null,
      rmtInf: rmtParts.join(' | ') || (rmtInfNode?.text ?? ''),
    },
  };
}

/**
 * Validate a real well-formed UNODC `goAML 5.x` (`<report>`) or FinCEN (`<EFilingBatchXML>`) XML tree.
 */
export function parseGoAmlOrFinCenXml(xmlStr) {
  const parsed = parseXmlSafe(xmlStr);
  if (!parsed.ok) {
    return { ok: false, schemaType: null, error: parsed.error };
  }
  const root = parsed.root;
  if (root.name === 'report') {
    const rentityId = findFirstDescendant(root, 'rentity_id')?.text;
    const reportCode = findFirstDescendant(root, 'report_code')?.text;
    const txs = findAllDescendants(root, 'transaction');
    const validTx =
      txs.length > 0 &&
      txs.every(
        (tx) =>
          Boolean(findFirstDescendant(tx, 't_from_my_client') || findFirstDescendant(tx, 't_from')) &&
          Boolean(findFirstDescendant(tx, 't_to_my_client') || findFirstDescendant(tx, 't_to')),
      );
    if (!rentityId || !reportCode || !validTx) {
      return { ok: false, schemaType: 'goAML_5x', error: 'GOAML_5X_REQUIRED_ELEMENTS_MISSING' };
    }
    return { ok: true, schemaType: 'goAML_5x', transactionCount: txs.length, error: null };
  }

  if (root.name === 'EFilingBatchXML') {
    const activities = findAllDescendants(root, 'Activity');
    if (activities.length === 0) {
      return { ok: false, schemaType: 'FinCEN_BSA_XML', error: 'FINCEN_ACTIVITY_MISSING' };
    }
    return { ok: true, schemaType: 'FinCEN_BSA_XML', activityCount: activities.length, error: null };
  }

  return { ok: false, schemaType: null, error: `UNSUPPORTED_SAR_XML_ROOT:${root.name}` };
}
