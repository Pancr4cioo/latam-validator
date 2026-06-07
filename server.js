/**
 * LATAM Document Validator API — Node.js/Express
 * Validates: RUT (CL), CPF/CNPJ (BR), CURP/RFC (MX), DNI/RUC (PE), NIT (CO)
 */

require("dotenv").config();
const express = require("express");
const app = express();
app.use(express.json());

// ---------------------------------------------------------------------------
// API Key auth
// ---------------------------------------------------------------------------

const VALID_KEYS = new Set(
  (process.env.API_KEYS || process.env.API_KEY || "")
    .split(",")
    .map((k) => k.trim())
    .filter(Boolean)
);

function authMiddleware(req, res, next) {
  if (VALID_KEYS.size === 0) return next(); // dev mode: no keys configured
  const key = req.headers["x-api-key"] || "";
  if (!VALID_KEYS.has(key))
    return res.status(401).json({ error: "Invalid or missing API key" });
  next();
}

const SUPPORTED = {
  CL: ["RUT"],
  BR: ["CPF", "CNPJ"],
  MX: ["CURP", "RFC"],
  PE: ["DNI", "RUC"],
  CO: ["NIT"],
};

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

function validateRUT(value) {
  const clean = value.toUpperCase().replace(/[.\s]/g, "").replace("-", "");
  if (!/^\d{7,8}[0-9K]$/.test(clean))
    return [false, value, "Formato inválido. Esperado: 12345678-9"];
  const body = clean.slice(0, -1);
  const given = clean.slice(-1);
  const weights = [2, 3, 4, 5, 6, 7, 2, 3];
  let total = 0;
  for (let i = 0; i < body.length; i++)
    total += parseInt(body[body.length - 1 - i]) * weights[i];
  const r = total % 11;
  const comp = 11 - r === 11 ? "0" : 11 - r === 10 ? "K" : String(11 - r);
  if (comp !== given)
    return [false, value, `Dígito verificador incorrecto. Esperado: ${comp}`];
  const fmt = parseInt(body).toLocaleString("es-CL").replace(/,/g, ".");
  return [true, `${fmt}-${given}`, null];
}

function validateCPF(value) {
  const d = value.replace(/\D/g, "");
  if (d.length !== 11) return [false, value, "CPF debe tener 11 dígitos"];
  if (new Set(d).size === 1) return [false, value, "CPF inválido (dígitos repetidos)"];
  const dv = (digits, factor) => {
    let sum = 0;
    for (let i = 0; i < factor - 1; i++) sum += parseInt(digits[i]) * (factor - i);
    const r = sum % 11;
    return r < 2 ? 0 : 11 - r;
  };
  if (dv(d, 10) !== parseInt(d[9]) || dv(d, 11) !== parseInt(d[10]))
    return [false, value, "Dígitos verificadores incorrectos"];
  return [true, `${d.slice(0,3)}.${d.slice(3,6)}.${d.slice(6,9)}-${d.slice(9)}`, null];
}

function validateCNPJ(value) {
  const d = value.replace(/\D/g, "");
  if (d.length !== 14) return [false, value, "CNPJ debe tener 14 dígitos"];
  if (new Set(d).size === 1) return [false, value, "CNPJ inválido (dígitos repetidos)"];
  const dv = (digits, weights) => {
    let sum = 0;
    for (let i = 0; i < weights.length; i++) sum += parseInt(digits[i]) * weights[i];
    const r = sum % 11;
    return r < 2 ? 0 : 11 - r;
  };
  const w1 = [5,4,3,2,9,8,7,6,5,4,3,2];
  const w2 = [6,5,4,3,2,9,8,7,6,5,4,3,2];
  if (dv(d, w1) !== parseInt(d[12]) || dv(d, w2) !== parseInt(d[13]))
    return [false, value, "Dígitos verificadores incorrectos"];
  return [true, `${d.slice(0,2)}.${d.slice(2,5)}.${d.slice(5,8)}/${d.slice(8,12)}-${d.slice(12)}`, null];
}

const CURP_RE = /^[A-Z]{4}\d{6}[HM](AS|BC|BS|CC|CL|CM|CS|CH|DF|DG|GT|GR|HG|JC|MC|MN|MS|NT|NL|OC|PL|QT|QR|SP|SL|SR|TC|TL|TS|VZ|YN|ZS|NE)[B-DF-HJ-NP-TV-Z]{3}[A-Z0-9]\d$/i;
const CURP_TBL = "0123456789ABCDEFGHIJKLMNÑOPQRSTUVWXYZ";

function validateCURP(value) {
  const c = value.trim().toUpperCase();
  if (c.length !== 18) return [false, value, "Debe tener 18 caracteres"];
  if (!CURP_RE.test(c)) return [false, value, "Formato de CURP inválido"];
  let total = 0;
  for (let i = 0; i < 17; i++) {
    const idx = CURP_TBL.indexOf(c[i]);
    if (idx >= 0) total += idx * (18 - i);
  }
  const chk = total % 10;
  if (String(chk) !== c[17])
    return [false, value, `Dígito verificador incorrecto. Esperado: ${chk}`];
  return [true, c, null];
}

function validateRFC(value) {
  const c = value.trim().toUpperCase().replace(/[\s-]/g, "");
  if (/^[A-ZÑ&]{4}\d{6}[A-Z0-9]{3}$/i.test(c) || /^[A-ZÑ&]{3}\d{6}[A-Z0-9]{3}$/i.test(c))
    return [true, c, null];
  return [false, value, "RFC inválido (física: 4L+6D+3H, moral: 3L+6D+3H)"];
}

function validateDNI(value) {
  const d = value.replace(/\D/g, "");
  if (d.length !== 8) return [false, value, "DNI debe tener 8 dígitos"];
  return [true, d, null];
}

function validateRUC(value) {
  const d = value.replace(/\D/g, "");
  if (d.length !== 11) return [false, value, "RUC debe tener 11 dígitos"];
  if (!["10","15","16","17","20"].some(p => d.startsWith(p)))
    return [false, value, "Prefijo de RUC inválido"];
  const w = [5,4,3,2,7,6,5,4,3,2];
  let sum = 0;
  for (let i = 0; i < 10; i++) sum += parseInt(d[i]) * w[i];
  let dv = 11 - (sum % 11);
  if (dv === 10) dv = 0;
  if (dv === 11) dv = 1;
  if (dv !== parseInt(d[10]))
    return [false, value, `Dígito verificador incorrecto. Esperado: ${dv}`];
  return [true, d, null];
}

function validateNIT(value) {
  const clean = value.replace(/[\s.,]/g, "");
  let base, given;
  if (clean.includes("-")) {
    const parts = clean.split("-");
    base = parts[0].replace(/\D/g, "");
    given = parts[1] ? parts[1].replace(/\D/g, "") : "";
  } else {
    const raw = clean.replace(/\D/g, "");
    base = raw.slice(0, -1);
    given = raw.slice(-1);
  }
  if (!/^\d+$/.test(base) || base.length < 6 || base.length > 10)
    return [false, value, "Base debe tener entre 6 y 10 dígitos"];
  const w = [3,7,13,17,19,23,29,37,41,43,47,53,59,67,71].slice(0, base.length);
  let sum = 0;
  for (let i = 0; i < base.length; i++)
    sum += parseInt(base[base.length - 1 - i]) * w[i];
  const r = sum % 11;
  const comp = r <= 1 ? 0 : 11 - r;
  if (given && String(comp) !== given)
    return [false, value, `Dígito verificador incorrecto. Esperado: ${comp}`];
  const fmt = parseInt(base).toLocaleString("es-CO").replace(/,/g, ".");
  return [true, `${fmt}-${comp}`, null];
}

const VALIDATORS = {
  "CL-RUT": validateRUT, "BR-CPF": validateCPF, "BR-CNPJ": validateCNPJ,
  "MX-CURP": validateCURP, "MX-RFC": validateRFC,
  "PE-DNI": validateDNI, "PE-RUC": validateRUC, "CO-NIT": validateNIT,
};

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

app.get("/", (req, res) => {
  res.json({ api: "LATAM Document Validator", version: "1.0.0", supported: SUPPORTED });
});

app.get("/health", (req, res) => res.json({ status: "ok" }));

app.post("/validate", authMiddleware, (req, res) => {
  const country  = (req.body.country || "").trim().toUpperCase();
  const docType  = (req.body.type    || "").trim().toUpperCase();
  const value    = (req.body.value   || "").trim();

  if (!SUPPORTED[country])
    return res.status(422).json({ error: `País inválido: '${country}'. Válidos: ${Object.keys(SUPPORTED).join(", ")}` });
  if (!SUPPORTED[country].includes(docType))
    return res.status(422).json({ error: `Tipo '${docType}' inválido para ${country}. Válidos: ${SUPPORTED[country].join(", ")}` });
  if (!value)
    return res.status(422).json({ error: "Campo 'value' requerido" });

  const [valid, normalized, error] = VALIDATORS[`${country}-${docType}`](value);
  res.json({ valid, normalized: valid ? normalized : null, country, type: docType, error });
});

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------

const PORT = process.env.PORT || 8000;
app.listen(PORT, () => console.log(`✓ Servidor corriendo en http://localhost:${PORT}`));
