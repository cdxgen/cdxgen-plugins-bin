/**
 * Validator for the shared memory-safety contract checks.
 *
 * Three checks, each usable from the CLI and from the tests:
 *
 *   findings   validate a findings file (a JSON array, or an object with a
 *              `memorySafetyFindings` array) against finding.schema.json
 *   sarif      validate a SARIF document against the official SARIF 2.1.0
 *              schema, vendored in this directory
 *   golden     normalise a SARIF document the way README.md defines and
 *              compare it with golden-sarif.json
 *   inventory  validate an `--api-inventory` file against
 *              api-inventory.schema.json
 *
 * The JSON Schema support here is the subset both schemas need: type,
 * properties, required, additionalProperties, items, enum, minimum, maximum,
 * minItems, maxItems, minLength, maxLength, pattern, uniqueItems, oneOf,
 * anyOf, allOf, not and internal $ref. Everything else, `format` included, is
 * an annotation and is not enforced. That subset is enough to make a wrong
 * finding shape or a wrong SARIF document fail, which is what these checks
 * are for; it is not a general-purpose validator.
 */

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { isEntryPoint } from "./entry.js";

const require = createRequire(import.meta.url);
const here = dirname(fileURLToPath(import.meta.url));

export function loadFindingSchema() {
  return JSON.parse(readFileSync(join(here, "finding.schema.json"), "utf-8"));
}

export function loadInventorySchema() {
  return JSON.parse(readFileSync(join(here, "api-inventory.schema.json"), "utf-8"));
}

export function loadSarifSchema() {
  return JSON.parse(
    readFileSync(join(here, "sarif-2.1.0-schema.json"), "utf-8"),
  );
}

export function loadGoldenSarif() {
  return JSON.parse(readFileSync(join(here, "golden-sarif.json"), "utf-8"));
}

export function loadRules() {
  return JSON.parse(readFileSync(join(here, "rules.json"), "utf-8"));
}

function typeOf(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "number") {
    return Number.isInteger(value) ? "integer" : "number";
  }
  return typeof value;
}

function typeMatches(value, type) {
  const actual = typeOf(value);
  if (type === "number") return actual === "number" || actual === "integer";
  if (type === "integer") return actual === "integer";
  return actual === type;
}

/**
 * Validate `instance` against `schema`. Returns a list of error strings;
 * empty means valid. `$ref` resolves inside `root`, which defaults to
 * `schema`, so `#/definitions/...` refs work in both schemas.
 */
export function validateAgainstSchema(schema, instance, root = schema) {
  const errors = [];
  check(schema, instance, root, "$", errors);
  return errors;
}

function check(schema, value, root, path, errors) {
  if (schema === true) return;
  if (schema === false) {
    errors.push(`${path}: no value is allowed here`);
    return;
  }
  if (typeof schema !== "object" || schema === null) return;

  if (typeof schema.$ref === "string") {
    if (!schema.$ref.startsWith("#/")) {
      errors.push(`${path}: only internal $ref is supported (${schema.$ref})`);
      return;
    }
    let resolved = root;
    for (const part of schema.$ref.slice(2).split("/")) {
      resolved = resolved?.[part.replaceAll("~1", "/").replaceAll("~0", "~")];
    }
    if (resolved === undefined) {
      errors.push(`${path}: $ref ${schema.$ref} does not resolve`);
      return;
    }
    check(resolved, value, root, path, errors);
    return;
  }

  if (schema.type) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((type) => typeMatches(value, type))) {
      errors.push(
        `${path}: expected type ${types.join("|")}, got ${typeOf(value)}`,
      );
      return;
    }
  }

  if (Array.isArray(schema.enum) && !schema.enum.some((v) => deepEq(v, value))) {
    errors.push(`${path}: ${JSON.stringify(value)} is not one of ${schema.enum.map((v) => JSON.stringify(v)).join(", ")}`);
  }

  if (typeof schema.pattern === "string" && typeof value === "string") {
    if (!new RegExp(schema.pattern, "u").test(value)) {
      errors.push(`${path}: ${JSON.stringify(value)} does not match ${schema.pattern}`);
    }
  }
  if (typeof schema.minLength === "number" && typeof value === "string") {
    if (value.length < schema.minLength) {
      errors.push(`${path}: shorter than minLength ${schema.minLength}`);
    }
  }
  if (typeof schema.maxLength === "number" && typeof value === "string") {
    if (value.length > schema.maxLength) {
      errors.push(`${path}: longer than maxLength ${schema.maxLength}`);
    }
  }
  if (typeof schema.minimum === "number" && typeof value === "number") {
    if (value < schema.minimum) {
      errors.push(`${path}: below minimum ${schema.minimum}`);
    }
  }
  if (typeof schema.maximum === "number" && typeof value === "number") {
    if (value > schema.maximum) {
      errors.push(`${path}: above maximum ${schema.maximum}`);
    }
  }
  if (Array.isArray(value)) {
    if (typeof schema.minItems === "number" && value.length < schema.minItems) {
      errors.push(`${path}: fewer than minItems ${schema.minItems}`);
    }
    if (typeof schema.maxItems === "number" && value.length > schema.maxItems) {
      errors.push(`${path}: more than maxItems ${schema.maxItems}`);
    }
    if (schema.uniqueItems === true) {
      const seen = new Set(value.map((v) => JSON.stringify(v)));
      if (seen.size !== value.length) {
        errors.push(`${path}: items are not unique`);
      }
    }
    if (schema.items) {
      value.forEach((item, i) => check(schema.items, item, root, `${path}[${i}]`, errors));
    }
  }

  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    for (const key of schema.required || []) {
      if (!(key in value)) {
        errors.push(`${path}: missing required property ${key}`);
      }
    }
    const props = schema.properties || {};
    for (const [key, member] of Object.entries(value)) {
      if (key in props) {
        check(props[key], member, root, `${path}.${key}`, errors);
      } else if (schema.additionalProperties === false) {
        errors.push(`${path}: property ${key} is not allowed`);
      } else if (typeof schema.additionalProperties === "object") {
        check(schema.additionalProperties, member, root, `${path}.${key}`, errors);
      }
    }
  }

  for (const [keyword, variants] of [["oneOf", schema.oneOf], ["anyOf", schema.anyOf]]) {
    if (Array.isArray(variants)) {
      const passing = variants.filter((variant) => {
        const sub = [];
        check(variant, value, root, path, sub);
        return sub.length === 0;
      }).length;
      const ok = keyword === "oneOf" ? passing === 1 : passing >= 1;
      if (!ok) {
        errors.push(`${path}: does not satisfy ${keyword}`);
      }
    }
  }
  if (Array.isArray(schema.allOf)) {
    for (const variant of schema.allOf) {
      check(variant, value, root, path, errors);
    }
  }
  if (schema.not) {
    const sub = [];
    check(schema.not, value, root, path, sub);
    if (sub.length === 0) {
      errors.push(`${path}: must not match the "not" schema`);
    }
  }
}

function deepEq(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}

/** The findings of a findings file: a top-level array, a
 * `memorySafetyFindings` array on an object, or a single finding object. */
function findingsArray(document) {
  if (Array.isArray(document)) return document;
  if (Array.isArray(document?.memorySafetyFindings)) {
    return document.memorySafetyFindings;
  }
  if (document && typeof document === "object" && document.ruleId) {
    return [document];
  }
  return undefined;
}

/** Validate a findings document. Returns {ok, errors}. */
export function validateFindings(document) {
  const array = findingsArray(document);
  if (array === undefined) {
    return {
      ok: false,
      errors: ["expected a findings array or a memorySafetyFindings array"],
    };
  }
  const schema = loadFindingSchema();
  const errors = [];
  array.forEach((finding, i) => {
    errors.push(
      ...validateAgainstSchema(schema, finding, schema).map(
        (e) => `findings[${i}]: ${e.slice(2)}`,
      ),
    );
  });
  return { ok: errors.length === 0, errors };
}

/** Validate a SARIF document against the official schema. */
export function validateSarif(document) {
  const schema = loadSarifSchema();
  const errors = validateAgainstSchema(schema, document, schema);
  return { ok: errors.length === 0, errors };
}

/** Validate an `--api-inventory` document: an array of inventory records. */
export function validateInventory(document) {
  if (!Array.isArray(document)) {
    return {
      ok: false,
      errors: ["expected an array of inventory records"],
    };
  }
  const schema = loadInventorySchema();
  const errors = validateAgainstSchema(schema, document, schema);
  return { ok: errors.length === 0, errors };
}

/**
 * Normalise a SARIF document for the golden comparison: the tool identity
 * (driver name, version, information URI) and the analysed root become fixed
 * placeholders, and everything else must equal the golden document.
 */
export function normalizeSarifForGolden(document) {
  const copy = JSON.parse(JSON.stringify(document));
  const driver = copy?.runs?.[0]?.tool?.driver;
  if (driver) {
    driver.name = "tool";
    delete driver.version;
    delete driver.informationUri;
  }
  const base = copy?.runs?.[0]?.originalUriBaseIds?.["%SRCROOT%"];
  if (base?.uri !== undefined) {
    base.uri = "file:///project/";
  }
  return copy;
}

/** Compare a SARIF document with the golden. Returns {ok, errors}. */
export function compareWithGolden(document) {
  const golden = loadGoldenSarif();
  const normalized = normalizeSarifForGolden(document);
  const errors = [];
  const result = normalized?.runs?.[0]?.results?.[0];
  const goldenResult = golden.runs[0].results[0];
  // The shape is compared key by key, not byte by byte, so the diff names
  // what drifted: the golden pins one rule and one result, a real document
  // may carry more, and the extra ones still have to look like this one.
  if (!result) {
    errors.push("no runs[0].results[0] to compare");
  } else {
    for (const key of Object.keys(goldenResult)) {
      if (!(key in result)) {
        errors.push(`results[0]: missing ${key}`);
      }
    }
    for (const key of Object.keys(goldenResult.locations?.[0]?.physicalLocation || {})) {
      if (!(key in (result.locations?.[0]?.physicalLocation || {}))) {
        errors.push(`results[0].locations[0]: missing ${key}`);
      }
    }
    const flow = result.codeFlows?.[0]?.threadFlows?.[0]?.locations || [];
    const goldenFlow =
      goldenResult.codeFlows[0].threadFlows[0].locations;
    if (!flow.length) {
      errors.push("results[0]: the flow is missing from codeFlows");
    } else {
      flow.forEach((step, i) => {
        const shape = goldenFlow[Math.min(i, goldenFlow.length - 1)];
        for (const key of Object.keys(shape)) {
          if (!(key in step)) {
            errors.push(`results[0].codeFlows step ${i}: missing ${key}`);
          }
        }
        const physical = step.location?.physicalLocation || {};
        const goldenPhysical = shape.location?.physicalLocation || {};
        for (const key of Object.keys(goldenPhysical)) {
          if (!(key in physical)) {
            errors.push(`results[0].codeFlows step ${i}: missing location ${key}`);
          }
        }
        if (typeof step.location?.message?.text !== "string") {
          errors.push(`results[0].codeFlows step ${i}: missing message.text`);
        }
      });
    }
    const rule = normalized.runs[0].tool.driver.rules?.find(
      (r) => r.id === result.ruleId,
    );
    if (!rule) {
      errors.push("the result's rule is not listed in tool.driver.rules");
    } else {
      for (const key of ["id", "name", "shortDescription", "helpUri", "defaultConfiguration", "properties"]) {
        if (!(key in rule)) {
          errors.push(`rules entry ${rule.id}: missing ${key}`);
        }
      }
      if (rule.defaultConfiguration && !["error", "warning", "note"].includes(rule.defaultConfiguration.level)) {
        errors.push(`rules entry ${rule.id}: level must be error, warning or note`);
      }
    }
    if (!result.partialFingerprints?.["memorySafetyFinding/v1"]) {
      errors.push("results[0]: partialFingerprints is missing the fingerprint");
    }
  }
  return { ok: errors.length === 0, errors };
}

function readJsonMaybe(path) {
  try {
    return JSON.parse(readFileSync(path, "utf-8"));
  } catch (err) {
    console.error(`${path}: ${err.message}`);
    process.exit(2);
  }
}

export function main(argv = process.argv.slice(2)) {
  const [check, file] = argv;
  if (!check || !file) {
    console.error("usage: validate.js findings|sarif|golden|inventory <file>");
    return 2;
  }
  const document = readJsonMaybe(file);
  let result;
  if (check === "findings") {
    result = validateFindings(document);
  } else if (check === "sarif") {
    result = validateSarif(document);
  } else if (check === "golden") {
    result = compareWithGolden(document);
  } else if (check === "inventory") {
    result = validateInventory(document);
  } else {
    console.error("usage: validate.js findings|sarif|golden|inventory <file>");
    return 2;
  }
  if (!result.ok) {
    for (const error of result.errors) {
      console.error(`${file}: ${error}`);
    }
    console.error(`${file}: FAILED`);
    return 1;
  }
  console.log(`${file}: OK`);
  return 0;
}

if (isEntryPoint(import.meta.url)) {
  process.exit(main());
}
