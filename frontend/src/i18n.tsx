// A small English/Spanish switch. The English text is the key; a missing
// Spanish entry falls back to English. Whitespace is normalised, so a long
// sentence can be written across several lines in the source.

import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";

export type Lang = "en" | "es";
const KEY = "utxora.lang";
const norm = (s: string) => s.replace(/\s+/g, " ").trim();

const ES: Record<string, string> = {
  // Navigation and header
  "Security intelligence": "Inteligencia de seguridad",
  "Overview": "Inicio",
  "Security report": "Reporte de seguridad",
  "Cardano Preprod": "Cardano Preprod (red de pruebas)",
  "Attacks run by Sentinel against the validators.": "Ataques que Sentinel ejecutó contra los validadores.",
  "Lock funds for someone and release them over time, with a contract that defends itself.":
    "Bloqueá fondos para alguien y liberalos con el tiempo, con un contrato que se defiende solo.",
  "Pausable vesting on Cardano Preprod, checked by the Security Gate.":
    "Vesting pausable en Cardano Preprod, verificado por el Security Gate.",
  "Not connected": "Sin conectar",
  "← Back": "← Volver",
  "Language": "Idioma",
  // Welcome
  "Welcome to UTXORA": "Bienvenida a UTXORA",
  "Lock tADA for someone and let it be released over time. Every transaction is checked by the Security Gate before you sign, and the contract has been attacked by Sentinel to prove it holds.":
    "Bloqueá tADA para alguien y dejá que se libere con el tiempo. El Security Gate revisa cada transacción antes de que firmes, y Sentinel ataca el contrato para demostrar que aguanta.",
  "Connect a Cardano wallet set to Preprod to start. You sign with your own wallet; UTXORA never holds your keys.":
    "Conectá una wallet de Cardano en Preprod para empezar. Firmás con tu propia wallet; UTXORA nunca tiene tus claves.",
  "Connect {name}": "Conectar {name}",
  "No Cardano wallet found. Install Lace or Eternl, set it to Preprod and reload.":
    "No se encontró ninguna wallet de Cardano. Instalá Lace o Eternl, ponela en Preprod y recargá.",
  "Koios Preprod token (optional)": "Token de Koios Preprod (opcional)",
  "public tier if empty": "nivel público si está vacío",
  // Roles and labels of actions
  "Administrator": "Administrador",
  "Beneficiary": "Beneficiario",
  "Locker": "Quien bloqueó",
  "Deploy": "Despliegue",
  "Lock": "Bloqueo",
  "Claim": "Reclamo",
  "Cancel": "Cancelación",
  "Apply": "Aplicación",
  "Propose pause": "Proponer pausa",
  "Propose unpause": "Proponer reanudar",
  // Vesting: status messages
  "Could not read the chain just now (the provider may be rate-limiting); showing the last state read. Retrying in 30 s.":
    "No se pudo leer la cadena ahora (el proveedor puede estar limitando pedidos); se muestra el último estado leído. Reintento en 30 s.",
  "{label} confirmed: {hash}.": "{label} confirmado: {hash}.",
  "{label} submitted: {hash}, not seen on chain after 5 minutes. Press Refresh later.":
    "{label} enviado: {hash}, no apareció en la cadena tras 5 minutos. Probá Actualizar más tarde.",
  "{label}: building…": "{label}: armando la transacción…",
  "{label}: Security Gate checking the transaction…": "{label}: el Security Gate está revisando la transacción…",
  "{label} blocked by the Security Gate: not signed.": "{label} bloqueado por el Security Gate: no se firmó.",
  "{label} submitted: {hash}. Waiting for it to be on chain…": "{label} enviado: {hash}. Esperando que llegue a la cadena…",
  "{label} failed: {error}": "{label} falló: {error}",
  "Settings UTxO not found": "No se encontró el UTxO de Settings",
  // Vesting: guide
  "How it works": "Cómo funciona",
  "Deploy the protocol": "Desplegar el protocolo",
  "Once per instance. It creates the pause switch; whoever deploys it is the administrator.":
    "Una vez por instancia. Crea el interruptor de pausa; quien lo despliega es el administrador.",
  "Lock funds": "Bloquear fondos",
  "Put tADA in the contract for a beneficiary. It becomes available little by little over time.":
    "Ponés tADA en el contrato para un beneficiario. Se va liberando de a poco con el tiempo.",
  "Claim or cancel": "Reclamar o cancelar",
  "The beneficiary claims what has vested. The locker can recover the rest after the recovery time.":
    "El beneficiario reclama lo ya liberado. Quien bloqueó recupera el resto pasado el tiempo de recuperación.",
  "Before your wallet is asked to sign, the": "Antes de pedirle la firma a tu wallet, el",
  "checks the transaction against the protocol's rules. If something is off, it is blocked and never reaches your wallet.":
    "revisa la transacción contra las reglas del protocolo. Si algo está mal, la bloquea y nunca llega a tu wallet.",
  // Vesting: stats and protocol
  "Protocol": "Protocolo",
  "Not deployed": "Sin desplegar",
  "Reading…": "Leyendo…",
  "Paused": "Pausado",
  "Live": "Activo",
  "Open locks": "Bloqueos abiertos",
  "Total locked": "Total bloqueado",
  "1. Protocol": "1. Protocolo",
  "The contract that holds the locked funds and the pause switch. While it is paused, nobody can claim or cancel.":
    "El contrato que guarda los fondos bloqueados y el interruptor de pausa. Mientras está pausado, nadie puede reclamar ni cancelar.",
  "Nothing deployed yet. Deploying makes your wallet the administrator, the only one who can pause.":
    "Todavía no hay nada desplegado. Al desplegar, tu wallet pasa a ser la administradora, la única que puede pausar.",
  "Deploy protocol": "Desplegar protocolo",
  "Refresh": "Actualizar",
  "Apply the pending change (available about 3 minutes after proposing)":
    "Aplicar el cambio pendiente (disponible unos 3 minutos después de proponerlo)",
  "Technical data": "Datos técnicos",
  "Contract address": "Dirección del contrato",
  "Contract hash": "Hash del contrato",
  "Pause switch ID": "ID del interruptor de pausa",
  "Public data of this instance; share it to use the same one elsewhere.":
    "Datos públicos de esta instancia; compartilos para usar la misma en otro lado.",
  // Vesting: lock form
  "+ New lock": "+ Nuevo bloqueo",
  "2. Lock funds": "2. Bloquear fondos",
  "The tADA go into the contract. The beneficiary can claim them gradually until the end of the vesting time.":
    "Los tADA entran al contrato. El beneficiario puede reclamarlos de a poco hasta el final del tiempo de vesting.",
  "Address of who can claim the funds (addr_test1…). Empty: yourself.":
    "Dirección de quien puede reclamar los fondos (addr_test1…). Vacío: vos misma.",
  "Amount (tADA)": "Monto (tADA)",
  "Total to lock, at least 2. Example: 10.": "Total a bloquear, mínimo 2. Ejemplo: 10.",
  "Vesting time (minutes)": "Tiempo de vesting (minutos)",
  "Until everything is available. 60 = 1 hour.": "Hasta que todo esté disponible. 60 = 1 hora.",
  "Recovery time (minutes)": "Tiempo de recuperación (minutos)",
  "After the end, you can take back what is unclaimed. 1440 = 24 h.":
    "Después del final, podés recuperar lo no reclamado. 1440 = 24 h.",
  // Vesting: locks
  "3. Your locks": "3. Tus bloqueos",
  "Claim takes what has already vested (beneficiary). Cancel returns the rest to whoever locked it, once the recovery time has passed.":
    "Reclamar toma lo que ya se liberó (beneficiario). Cancelar devuelve el resto a quien bloqueó, una vez pasado el tiempo de recuperación.",
  "No locks yet. Create one in step 2.": "Todavía no hay bloqueos. Creá uno en el paso 2.",
  "locked of {total} originally; vested so far {vested}, claimable now {claimable}. From {from} to {to}.":
    "bloqueados de {total} originales; liberados hasta ahora {vested}, reclamables ahora {claimable}. Desde {from} hasta {to}.",
  "Claim what has vested": "Reclamar lo liberado",
  // Gate
  "Security Gate: {label} {state}": "Security Gate: {label} {state}",
  "allowed": "permitido",
  "blocked": "bloqueado",
  "Every rule of the protocol holds for this transaction. It was sent to your wallet to sign.":
    "Se cumplen todas las reglas del protocolo en esta transacción. Se envió a tu wallet para que la firmes.",
  "This transaction breaks a rule of the protocol. It was not sent to your wallet.":
    "Esta transacción rompe una regla del protocolo. No se envió a tu wallet.",
  "invariant {n}": "invariante {n}",
  // Security report
  "Vulnerable lab validator": "Validador de laboratorio vulnerable",
  "Fixed lab validator": "Validador de laboratorio corregido",
  "UTXORA vesting": "Vesting de UTXORA",
  'Sentinel plays the attacker: it tries to steal or lock funds from the contract. If an attack works, the contract has a flaw ("Confirmed"). If the contract refuses it, that rule holds ("Rejected").':
    'Sentinel hace de atacante: intenta robar o bloquear fondos del contrato. Si un ataque funciona, el contrato tiene una falla ("Confirmed"). Si el contrato lo rechaza, esa regla se sostiene ("Rejected").',
  "Attacks run": "Ataques ejecutados",
  "Broke the invariant": "Rompieron la invariante",
  "Refused by the validator": "Rechazados por el validador",
  "{n} broken": "{n} rotos",
  "Held": "Aguantó",
  "Results": "Resultados",
  "Confirmed {n}": "Confirmed (funcionó) {n}",
  "Rejected {n}": "Rejected (rechazado) {n}",
  "Other {n}": "Otros {n}",
  "Executed {date} on a {env}. Confirmed: the attack ran and broke the invariant on chain. Rejected: the validator refused it ({evaluator}). These results cover these attacks only; they are not an audit.":
    "Ejecutado el {date} en {env}. Confirmed: el ataque corrió y rompió la invariante en la cadena. Rejected: el validador lo rechazó ({evaluator}). Estos resultados cubren solo estos ataques; no son una auditoría.",
  "Attacks": "Ataques",
  "Evidence": "Evidencia",
};

type Vars = Record<string, string | number>;
type Ctx = { lang: Lang; setLang: (l: Lang) => void; tr: (en: string, vars?: Vars) => string };
const LangContext = createContext<Ctx>({ lang: "en", setLang: () => {}, tr: (s) => s });

const initial = (): Lang => {
  try {
    const saved = localStorage.getItem(KEY);
    if (saved === "en" || saved === "es") return saved;
  } catch {
    /* no storage: use the browser's language */
  }
  return navigator.language.toLowerCase().startsWith("es") ? "es" : "en";
};

export function LangProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(initial);
  const setLang = (l: Lang) => {
    setLangState(l);
    try {
      localStorage.setItem(KEY, l);
    } catch {
      /* keep the choice for this visit only */
    }
  };
  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);
  const tr = useCallback(
    (en: string, vars?: Vars) => {
      const key = norm(en);
      let s = lang === "es" ? (ES[key] ?? key) : key;
      for (const [k, v] of Object.entries(vars ?? {})) s = s.split(`{${k}}`).join(String(v));
      return s;
    },
    [lang],
  );
  return <LangContext.Provider value={{ lang, setLang, tr }}>{children}</LangContext.Provider>;
}

export const useLang = () => useContext(LangContext);
export const useT = () => useContext(LangContext).tr;
