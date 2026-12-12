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
  // Security Center
  "View as a table": "Ver como tabla", "Item": "Elemento", "Value": "Valor", "Time": "Hora", "Event": "Evento",
  "Findings by severity": "Hallazgos por severidad", "Findings by category": "Hallazgos por categoría",
  "Critical": "Crítica", "High": "Alta",
  "From hypothesis to fix": "De la hipótesis a la corrección",
  "Hypotheses": "Hipótesis", "Attack plans": "Planes de ataque", "Executed": "Ejecutados", "Confirmed on chain": "Confirmados", "Attacks that broke the invariant": "Ataques que rompieron la invariante",
  "Verdicts by validator": "Veredictos por validador", "Confirmed": "Confirmado", "Rejected": "Rechazado", "Other": "Otro",
  "tADA held by the contract": "tADA en el contrato", "Activity by type": "Actividad por tipo",
  "Vulnerability Researcher": "Investigador de vulnerabilidades", "Attack Generator": "Generador de ataques", "Transaction Builder": "Constructor de transacciones", "Security Verifier": "Verificador de seguridad", "Remediation & Regression": "Remediación y regresión",
  "Reads the validator's source and proposes where it could be broken. It works blind: it is not told the known flaws.": "Lee el código del validador y propone dónde podría romperse. Trabaja a ciegas: no se le dicen las fallas conocidas.",
  "Builds those transactions and runs them against the real validator, next to an honest control. No AI runs here, so the verdict cannot be argued.": "Arma esas transacciones y las ejecuta contra el validador real, junto a un control honesto. Aquí no corre ninguna IA, así que el veredicto no se puede discutir.",
  "Reviews each verdict and can only make it more cautious, never raise it, when the evidence does not hold up.": "Revisa cada veredicto y solo puede volverlo más cauteloso, nunca subirlo, cuando la evidencia no alcanza.",
  "Proposes a patch, then runs every attack again to prove it is rejected and that honest use still works.": "Propone un parche y vuelve a ejecutar cada ataque para probar que se rechaza y que el uso honesto sigue funcionando.",
  "Five specialised agents audit the contracts in sequence, coordinated by an Orchestrator. Each one's output is the next one's input, and every verdict comes from running the attack, never from an agent's opinion.": "Cinco agentes especializados auditan los contratos en secuencia, coordinados por un Orquestador. La salida de cada uno es la entrada del siguiente, y cada veredicto sale de ejecutar el ataque, nunca de la opinión de un agente.",
  "Orchestrator": "Orquestador",
  "Runs the five agents in order and passes structured data, never free text, from one to the next. It never judges a contract itself. A stage that fails is recorded, and never stops the run.": "Ejecuta los cinco agentes en orden y pasa datos estructurados, nunca texto libre, de uno al siguiente. Nunca juzga un contrato por sí mismo. Una etapa que falla queda registrada y nunca detiene la corrida.",
  "Agent {n}": "Agente {n}", "Deterministic": "Determinista",
  "{validators} validators studied, {hypotheses} hypotheses proposed.": "{validators} validadores estudiados, {hypotheses} hipótesis propuestas.",
  "{plans} attack plans written.": "{plans} planes de ataque escritos.",
  "{executed} attacks executed.": "{executed} ataques ejecutados.",
  "{lowered} verdicts made more cautious.": "{lowered} veredictos vueltos más cautelosos.",
  "{patches} patches proposed for {findings} findings.": "{patches} parches propuestos para {findings} hallazgos.",
  "Found by": "Encontrado por", "Verified by": "Verificado por", "Fix by": "Corrección de",
  "A team of AI agents": "Un equipo de agentes de IA",
  "Five agents work in sequence, coordinated by an Orchestrator. One finds weaknesses, one attacks, one runs the attack for real, one checks the evidence and one proposes the fix.": "Cinco agentes trabajan en secuencia, coordinados por un Orquestador. Uno encuentra debilidades, uno ataca, uno ejecuta el ataque de verdad, uno revisa la evidencia y uno propone la corrección.",
  "Meet the agents →": "Conocer a los agentes →",
  "Locked: deploy the protocol in step 1 first.": "Bloqueado: primero desplegá el protocolo en el paso 1.",
  "Locked: you need a protocol and at least one lock first.": "Bloqueado: primero necesitás un protocolo y al menos un bloqueo.",
  "The amount must be at least 2 tADA.": "El monto debe ser de al menos 2 tADA.",
  "The vesting time must be at least 1 minute.": "El tiempo de vesting debe ser de al menos 1 minuto.",
  "The recovery time must be at least 1 minute.": "El tiempo de recuperación debe ser de al menos 1 minuto.",
  "The beneficiary must be a wallet address, not a script.": "El beneficiario debe ser una dirección de wallet, no un script.",
  "The beneficiary is not a valid address.": "El beneficiario no es una dirección válida.",
  "What is UTXORA?": "¿Qué es UTXORA?",
  "A continuous security platform for Cardano smart contracts. Instead of auditing a contract once, UTXORA keeps attacking it, verifies the result and watches it once it is live.": "Una plataforma de seguridad continua para contratos inteligentes de Cardano. En vez de auditar un contrato una sola vez, UTXORA lo sigue atacando, verifica el resultado y lo vigila cuando ya está en producción.",
  "It comes with a working example so you can see all of it in action: a vesting contract, which locks money for someone and releases it little by little, like a salary or a grant paid over time.": "Viene con un ejemplo funcionando para que veas todo en acción: un contrato de vesting, que bloquea plata para alguien y la libera de a poco, como un sueldo o una beca que se paga con el tiempo.",
  "Operations": "Gestión de fondos",
  "Use the example contract: lock tADA for someone, and let them claim it as it vests.": "Usá el contrato de ejemplo: bloqueá tADA para alguien y dejá que los reclame a medida que se liberan.",
  "Start with Vesting →": "Empezar con Vesting →",
  "AI agents attack the contract and prove each finding by running it.": "Agentes de IA atacan el contrato y prueban cada hallazgo ejecutándolo.",
  "Attacks as real transactions: did the validator accept or reject them?": "Ataques como transacciones reales: ¿el validador los aceptó o los rechazó?",
  "Findings with severity, evidence and a fix that is verified by running it again.": "Hallazgos con severidad, evidencia y una corrección verificada volviendo a ejecutarla.",
  "Checks every transaction against the rules before your wallet signs it.": "Revisa cada transacción contra las reglas antes de que tu wallet la firme.",
  "A signed record of the audit. Its hash can be recorded on Cardano.": "Un registro firmado de la auditoría. Su hash se puede registrar en Cardano.",
  "Proof that the audited code is the script that is deployed.": "Prueba de que el código auditado es el script que está desplegado.",
  "Watches the live contract and raises an alert when a rule breaks.": "Vigila el contrato en vivo y avisa cuando se rompe una regla.",
  "An example": "Un ejemplo",
  "Ana wants to give Bruno 100 tADA, paid over 60 minutes.": "Ana quiere darle a Bruno 100 tADA, pagados durante 60 minutos.",
  "Ana locks 100 tADA in the contract and names Bruno as the beneficiary.": "Ana bloquea 100 tADA en el contrato y pone a Bruno como beneficiario.",
  "After 30 minutes, 50 tADA have vested. Bruno can claim them.": "A los 30 minutos ya se liberaron 50 tADA. Bruno puede reclamarlos.",
  "After 60 minutes, all 100 are his. Whatever he has not claimed stays available to him.": "A los 60 minutos los 100 son de él. Lo que no haya reclamado sigue disponible para él.",
  "If Bruno never shows up, Ana can take back what is left once the recovery time has passed, so the money is never lost.": "Si Bruno nunca aparece, Ana puede recuperar lo que quede una vez pasado el tiempo de recuperación, así que la plata nunca se pierde.",
  "Who does what": "Quién hace qué",
  "The person who locks the funds (Ana). Can recover what is left after the recovery time.": "La persona que bloquea los fondos (Ana). Puede recuperar lo que quede pasado el tiempo de recuperación.",
  "The person who receives them (Bruno). Can claim what has vested.": "La persona que los recibe (Bruno). Puede reclamar lo que ya se liberó.",
  "Whoever deployed the protocol. The only one who can pause it, which freezes every claim and cancel.": "Quien desplegó el protocolo. Es la única que puede pausarlo, lo que congela todo reclamo y cancelación.",
  "What to enter when you lock funds": "Qué poner al bloquear fondos",
  "The address (starts with addr_test1…) of who will receive the funds. Leave it empty to lock for yourself, which is the easiest way to try it.": "La dirección (empieza con addr_test1…) de quien va a recibir los fondos. Dejalo vacío para bloquear para vos misma, que es la forma más fácil de probar.",
  "Amount": "Monto",
  "How many tADA to lock, at least 2. Try 10. tADA are test coins with no real value.": "Cuántos tADA bloquear, mínimo 2. Probá con 10. Los tADA son monedas de prueba sin valor real.",
  "Vesting time": "Tiempo de vesting",
  "Minutes until everything is available. With 60, about 1 tADA of every 10 becomes claimable every 6 minutes.": "Minutos hasta que todo esté disponible. Con 60, cada 6 minutos se libera cerca de 1 de cada 10 tADA.",
  "Recovery time": "Tiempo de recuperación",
  "Minutes after the end when the locker can take back anything unclaimed. 1440 is 24 hours. To test a cancel quickly, use 1.": "Minutos después del final en que quien bloqueó puede recuperar lo no reclamado. 1440 son 24 horas. Para probar una cancelación rápido, usá 1.",
  "Spend": "Gasto", "Resumed": "Reanudado", "Change proposed": "Cambio propuesto", "Funds without a datum": "Fondos sin datum",
  "There is no instance to watch from this browser yet. Deploy one in Vesting, and Sentinel will start watching it.": "Todavía no hay una instancia para vigilar desde este navegador. Desplegá una en Vesting y Sentinel empieza a vigilarla.",
  "Sentinel reads the chain every 30 seconds. It classifies each transaction on your vesting contract and its pause switch, and raises an alert when one breaks a rule of the protocol.": "Sentinel lee la cadena cada 30 segundos. Clasifica cada transacción de tu contrato de vesting y de su interruptor de pausa, y avisa cuando una rompe una regla del protocolo.",
  "Sentinel": "Sentinel", "Cannot read the chain": "No puede leer la cadena", "Watching": "Vigilando", "Alerts": "Alertas", "Events seen": "Eventos vistos",
  "Nothing on the chain breaks the protocol's rules.": "Nada en la cadena rompe las reglas del protocolo.",
  "Last check": "Última revisión", "Scanning…": "Revisando…", "Scan now": "Revisar ahora",
  "Activity": "Actividad", "Nothing has happened on this instance yet.": "Todavía no pasó nada en esta instancia.",
  "What Sentinel watches": "Qué vigila Sentinel",
  "Spent while the protocol was paused": "Gastado mientras el protocolo estaba pausado",
  "More than what had vested left the script": "Salió del script más de lo ya liberado",
  "A continuing output has a different datum": "Una salida que continúa tiene otro datum",
  "Funds sent to an address that is not a party of the lock": "Fondos enviados a una dirección que no es parte del bloqueo",
  "Funds sent to the vesting script without a valid datum": "Fondos enviados al script de vesting sin un datum válido",
  "It cannot see signatures: a spend without the right signature is refused by the validator before it reaches the chain. It only reads transactions that are already on the chain.": "No puede ver las firmas: un gasto sin la firma correcta lo rechaza el validador antes de llegar a la cadena. Solo lee transacciones que ya están en la cadena.",
  "Building the transaction…": "Armando la transacción…",
  "Submitted. It will be on the chain in about a minute.": "Enviada. Estará en la cadena en alrededor de un minuto.",
  "Failed: {error}": "Falló: {error}",
  "A signed record of one audit: which code was analysed, which attacks ran, what they returned and which files back it. Anyone can check it without trusting this page.": "Un registro firmado de una auditoría: qué código se analizó, qué ataques se ejecutaron, qué devolvieron y qué archivos lo respaldan. Cualquiera puede comprobarlo sin confiar en esta página.",
  "Attacks on UTXORA vesting": "Ataques al vesting de UTXORA", "rejected": "rechazados",
  "Verification": "Verificación",
  "The certificate's hash matches its content": "El hash del certificado coincide con su contenido",
  "The signature is valid": "La firma es válida", "key": "clave",
  "This browser could not check it ({reason}). Try a recent Chrome, Firefox or Safari.": "Este navegador no pudo comprobarla ({reason}). Probá con un Chrome, Firefox o Safari reciente.",
  "The evidence files are the ones signed": "Los archivos de evidencia son los que se firmaron",
  "The signature proves whoever holds the key issued this certificate, not who that is. Compare the key with one you trust, or look for its hash on Cardano below.": "La firma prueba que quien tiene la clave emitió este certificado, no quién es. Compará la clave con una de confianza, o buscá su hash en Cardano abajo.",
  "What was certified": "Qué se certificó", "Code": "Código", "source": "fuente", "Compiler": "Compilador", "Agents": "Agentes", "Issued": "Emitido",
  "UTXORA vesting under attack": "El vesting de UTXORA bajo ataque", "Limits": "Límites",
  "Record it on Cardano": "Registrarlo en Cardano",
  "Writes the certificate's hash in a transaction (a short CIP-20 message), so the date and the exact content cannot be disputed later. It costs only the network fee.": "Escribe el hash del certificado en una transacción (un mensaje corto CIP-20), para que la fecha y el contenido exacto no se puedan discutir después. Solo cuesta la comisión de la red.",
  "Recorded in": "Registrado en",
  "Record the hash on Cardano": "Registrar el hash en Cardano",
  "Connect your wallet in Vesting first.": "Conectá primero tu wallet en Vesting.",
  "Download the certificate": "Descargar el certificado",
  "The chain of evidence from the source code to the script your instance uses. Each step can be checked, and the ones this page can repeat in your browser are repeated now.": "La cadena de evidencia desde el código fuente hasta el script que usa tu instancia. Cada paso se puede comprobar, y los que esta página puede repetir en tu navegador se repiten ahora.",
  "1. Source code": "1. Código fuente",
  "{n} files of the on-chain project, with one combined hash.": "{n} archivos del proyecto on-chain, con un único hash combinado.",
  "Commit": "Commit",
  "with changes not yet committed": "con cambios sin commitear",
  "2. Reproducible build": "2. Compilación reproducible",
  "The project was compiled again from scratch with {compiler} and produced the same script hashes.": "El proyecto se compiló de nuevo desde cero con {compiler} y dio los mismos hashes de script.",
  "Compiling again produced different script hashes.": "Al compilar de nuevo se obtuvieron hashes de script distintos.",
  "Not checked: {reason}": "No verificado: {reason}",
  "3. The code in this app": "3. El código en esta app",
  "{n} compiled validators in this app match the record (hashed here, in your browser).": "{n} validadores compilados en esta app coinciden con el registro (calculados acá, en tu navegador).",
  "Checking…": "Verificando…",
  "Vesting validator": "Validador de vesting",
  "4. Your deployed instance": "4. Tu instancia desplegada",
  "No instance deployed from this browser yet. Deploy one in Vesting to check it here.": "Todavía no desplegaste ninguna instancia desde este navegador. Desplegá una en Vesting para comprobarla acá.",
  "The script of your instance is that code with your pause switch applied. It holds {n} lock(s).": "El script de tu instancia es ese código con tu interruptor de pausa aplicado. Tiene {n} bloqueo(s).",
  "What this does not prove: that nobody changed the source after the record was made. Regenerate it with `just provenance` and compare.": "Lo que esto no prueba: que nadie cambió el código después de hacer el registro. Regeneralo con `just provenance` y compará.",
  "Compiled scripts": "Scripts compilados",
  "A signed certificate of each audit: which contract was analysed, which tests ran and their results, with its hash ready to be recorded on Cardano.": "Un certificado firmado de cada auditoría: qué contrato se analizó, qué pruebas se ejecutaron y sus resultados, con su hash listo para registrarse en Cardano.",
  "Links the source code, the build and the script deployed on Preprod, so you can check that what was audited is what runs.": "Vincula el código fuente, la compilación y el script desplegado en Preprod, para comprobar que lo auditado es lo que se ejecuta.",
  "Events detected on the chain, state changes, suspicious transactions and alerts for the deployed contract.": "Eventos detectados en la cadena, cambios de estado, transacciones sospechosas y alertas del contrato desplegado.",
  "Security Center": "Centro de seguridad",
  "AI Security Engine": "Motor de seguridad con IA",
  "Attack Simulator": "Simulador de ataques",
  "Security Gate": "Security Gate",
  "Security Reports": "Reportes de seguridad",
  "Audit Certificates": "Certificados de auditoría",
  "Script Verification": "Verificación del script",
  "Sentinel Monitoring": "Monitoreo de Sentinel",
  "Audits run by several AI agents that attack the contract and prove their findings.": "Auditorías hechas por varios agentes de IA que atacan el contrato y prueban sus hallazgos.",
  "Attacks reproduced as real transactions, and whether the validator accepted them.": "Ataques reproducidos como transacciones reales, y si el validador los aceptó.",
  "The checks that protect every transaction before you sign it.": "Las verificaciones que protegen cada transacción antes de que la firmes.",
  "Vulnerabilities, impact, evidence and fixes, verified by running them again.": "Vulnerabilidades, impacto, evidencia y soluciones, verificadas volviendo a ejecutarlas.",
  "A signed record of what was audited and the results.": "Un registro firmado de qué se auditó y con qué resultados.",
  "Proof that the audited code is the script deployed on Preprod.": "Prueba de que el código auditado es el script desplegado en Preprod.",
  "Sentinel watching the deployed contract for changes and suspicious transactions.": "Sentinel vigilando el contrato desplegado: cambios y transacciones sospechosas.",
  "Several specialised AI agents audit the contracts in sequence. Each one's output is the next one's input, and every verdict comes from running the attack, never from the agent's opinion.": "Varios agentes de IA especializados auditan los contratos en secuencia. La salida de cada uno es la entrada del siguiente, y cada veredicto sale de ejecutar el ataque, nunca de la opinión del agente.",
  "Model": "Modelo", "Findings": "Hallazgos", "Fixes verified": "Correcciones verificadas", "Blind run": "Corrida a ciegas", "Yes": "Sí", "No": "No",
  "The pipeline": "El flujo", "Last run": "Última corrida",
  "1. Researcher": "1. Investigador", "2. Attack Generator": "2. Generador de ataques", "3. Executor": "3. Ejecutor", "4. Security Verifier": "4. Verificador de seguridad", "5. Remediation": "5. Remediación",
  "Turns each hypothesis into a concrete attack: the transactions an attacker would build.": "Convierte cada hipótesis en un ataque concreto: las transacciones que armaría un atacante.",
  "Runs the attack against the real validator, next to an honest control transaction.": "Ejecuta el ataque contra el validador real, junto a una transacción de control honesta.",
  "Reviews each verdict and lowers it when the evidence does not hold up.": "Revisa cada veredicto y lo baja cuando la evidencia no alcanza.",
  "Proposes a patch, then runs the attack again to prove it is rejected and honest use still works.": "Propone un parche y vuelve a correr el ataque para probar que se rechaza y que el uso honesto sigue funcionando.",
  "Details": "Detalles", "Validator": "Validador", "Script hash": "Hash del script", "Assets at risk": "Activos en riesgo", "Why it happens": "Por qué ocurre", "Severity": "Severidad",
  "original validator": "validador original", "with the proposed fix": "con la corrección propuesta", "Proposed solution": "Solución propuesta",
  "Honest use still works": "El uso honesto sigue funcionando", "Regressions": "Regresiones",
  "Other attacks": "Otros ataques", "Attacks that did not become a confirmed finding, with the verdict after the Security Verifier.": "Ataques que no llegaron a ser un hallazgo confirmado, con el veredicto tras el Verificador.",
  "Generated": "Generado", "Reproduce": "Reproducir",
  "Your contract: node evaluation on Preprod": "Tu contrato: evaluación en un nodo de Preprod",
  "What is being attacked": "Qué se está atacando", "Lab": "Laboratorio", "Your contract": "Tu contrato",
  "Practice contracts, vulnerable on purpose": "Contratos de práctica, vulnerables a propósito",
  "Four small contracts built with known flaws, each with a fixed twin. Sentinel's agents attack them on a local devnet to prove they find real flaws and that the fixes work. The findings and charts below come from these. They are not about your vesting.": "Cuatro contratos pequeños hechos con fallos conocidos, cada uno con su gemelo corregido. Los agentes de Sentinel los atacan en una devnet local para demostrar que encuentran fallos reales y que las correcciones funcionan. Los hallazgos y gráficos de abajo vienen de ellos. No son sobre tu vesting.",
  "UTXORA vesting, deployed on Preprod": "Vesting de UTXORA, desplegado en Preprod",
  "The real contract. It is attacked in the Your contract page, where a Preprod node judges each attack. Every attack should be rejected: a Confirmed one would be a bug in UTXORA.": "El contrato real. Se ataca en la página Tu contrato, donde un nodo de Preprod juzga cada ataque. Todos deberían ser rechazados: uno Confirmed sería un bug de UTXORA.",
  "A practice contract, vulnerable on purpose. Not your vesting.": "Un contrato de práctica, vulnerable a propósito. No es tu vesting.",
  "Every finding here is in a Lab contract, vulnerable on purpose, and not in your vesting. Your contract is in the Your contract page.": "Todos los hallazgos de aquí son de un contrato de Laboratorio, vulnerable a propósito, y no de tu vesting. Tu contrato está en la página Tu contrato.",
  "Attack Library": "Biblioteca de ataques",
  "Every attack UTXORA knows, replayed against each new version so a fixed flaw cannot come back.": "Todos los ataques que UTXORA conoce, repetidos contra cada versión nueva para que un fallo corregido no pueda volver.",
  "Every attack UTXORA knows, replayed on each new version so a fixed flaw cannot come back.": "Todos los ataques que UTXORA conoce, repetidos en cada versión nueva para que un fallo corregido no pueda volver.",
  "attacks remembered": "ataques recordados",
  "Every attack UTXORA learns is saved as a case. When the contract changes, all of them are replayed, so a flaw that was fixed cannot quietly come back.": "Cada ataque que UTXORA aprende se guarda como un caso. Cuando el contrato cambia, se repiten todos, así que un fallo que se corrigió no puede volver sin que se note.",
  "on your vesting": "sobre tu vesting",
  "from lab findings": "de hallazgos del laboratorio",
  "replay runs": "repeticiones",
  "regressions": "regresiones",
  "An attack is found": "Se encuentra un ataque",
  "By an agent, by hand, or as a confirmed finding.": "Por un agente, a mano o como hallazgo confirmado.",
  "It is saved as a case": "Se guarda como un caso",
  "With the rule it tries to break and the verdict it must get.": "Con la regla que intenta romper y el veredicto que debe obtener.",
  "It is replayed on every version": "Se repite en cada versión",
  "A Preprod node judges it, no deployment needed.": "Lo juzga un nodo de Preprod, sin necesidad de desplegar.",
  "A regression fails the run": "Una regresión hace fallar la corrida",
  "An attack that was rejected and now works is flagged.": "Un ataque que se rechazaba y ahora funciona queda marcado.",
  "The memory wall": "El muro de memoria",
  "One tile per attack. Green: it is still rejected by the contract. Click a tile to read the case.": "Un cuadro por ataque. Verde: el contrato lo sigue rechazando. Haz clic en un cuadro para leer el caso.",
  "Still rejected": "Sigue rechazado",
  "REGRESSION": "REGRESIÓN",
  "Could not run": "No se pudo correr",
  "Not run last time": "No se corrió la última vez",
  "Never run": "Nunca corrido",
  "your vesting": "tu vesting",
  "lab": "laboratorio",
  "By category": "Por categoría",
  "Authorization and timing": "Autorización y tiempos",
  "The cases": "Los casos",
  "All": "Todos",
  "Your vesting": "Tu vesting",
  "Any category": "Cualquier categoría",
  "No case matches this filter.": "Ningún caso coincide con este filtro.",
  "Rule it tries to break": "Regla que intenta romper",
  "Target": "Objetivo",
  "Category": "Categoría",
  "The verdict it must get": "El veredicto que debe obtener",
  "Origin": "Origen",
  "A confirmed finding": "Un hallazgo confirmado",
  "Written by hand": "Escrito a mano",
  "The Researcher agent": "El agente Investigador",
  "Transactions": "Transacciones",
  "control": "control",
  "setup": "preparación",
  "attack": "ataque",
  "Replay history": "Historial de repeticiones",
  "No replay has been run yet: `just regress`.": "Todavía no se ha repetido ninguno: `just regress`.",
  "When": "Cuándo",
  "Version": "Versión",
  "Passed": "Pasaron",
  "Errors": "Errores",
  "Skipped": "Omitidos",
  "with uncommitted changes": "con cambios sin commitear",
  "Replay it yourself": "Repítelo tú",
  "What this shows: that the attacks UTXORA already knows are still rejected. It does not show that the contract is secure, only that nothing known has come back. Nothing is signed or submitted when a case is replayed.": "Lo que muestra: que los ataques que UTXORA ya conoce siguen siendo rechazados. No demuestra que el contrato sea seguro, solo que no ha vuelto nada de lo conocido. Al repetir un caso no se firma ni se envía nada.",
  "Summary": "Resumen", "Corrected code": "Código corregido", "Copy patch": "Copiar parche", "Copied": "Copiado",
  "Fix verified": "Corrección verificada", "Fix not verified": "Corrección no verificada", "compiles": "compila", "tests": "tests",
  "No fixes have been proposed yet.": "Todavía no se propuso ninguna corrección.",
  "{n} of {total} attacks rejected after the fix": "{n} de {total} ataques rechazados tras la corrección",
  "Each attack, before and after": "Cada ataque, antes y después",
  "Corrected code proposed by the Remediation & Regression agent for each flawed lab contract. They are proposals to review: nothing is applied to the repository. To use one, save it as a file and run `git apply` on it.": "Código corregido que propuso el agente Remediation & Regression para cada contrato del laboratorio con fallos. Son propuestas para revisar: no se aplica nada al repositorio. Para usar una, guárdala en un archivo y ejecuta `git apply` con él.",
  "Lab results": "Resultados del laboratorio", "Other lab attacks": "Otros ataques del laboratorio",
  "Lab attacks that did not become a confirmed finding, with the verdict after the Security Verifier.": "Ataques del laboratorio que no llegaron a ser un hallazgo confirmado, con el veredicto tras el Verificador.",
  "Each attack is judged twice: by Mesh's local evaluator and by a Preprod node through Ogmios. Nothing is signed or submitted, and no funds are locked.": "Cada ataque se juzga dos veces: por el evaluador local de Mesh y por un nodo de Preprod mediante Ogmios. No se firma ni se envía nada, y no se bloquean fondos.",
  "as expected, with both evaluators agreeing": "como se esperaba, con los dos evaluadores de acuerdo",
  "Local": "Local", "Node": "Nodo", "protocol": "protocolo", "paused": "en pausa", "live": "activo",
  "The Security Gate is a second line of defence that runs in your browser. Before your wallet is asked to sign, it reads the transaction and checks these rules. If one fails, the transaction never reaches your wallet.": "El Security Gate es una segunda línea de defensa que corre en tu navegador. Antes de pedirle la firma a tu wallet, lee la transacción y verifica estas reglas. Si una falla, la transacción nunca llega a tu wallet.",
  "What it checks": "Qué verifica",
  "The protocol is not paused (claim and cancel)": "El protocolo no está pausado (reclamo y cancelación)",
  "The state UTxO is the real one, not a copy": "El UTxO de estado es el verdadero, no una copia",
  "The lock is what was asked for": "El bloqueo es lo que se pidió",
  "Signed by the beneficiary (claim) or the locker (cancel)": "Firmado por el beneficiario (reclamo) o por quien bloqueó (cancelación)",
  "Funds go only to your wallet and the script": "Los fondos van solo a tu wallet y al script",
  "Your balance changes as expected": "Tu saldo cambia como se espera",
  "The fee is reasonable": "La comisión es razonable",
  "A Preprod node evaluates the scripts": "Un nodo de Preprod evalúa los scripts",
  "You see its verdict in Vesting every time you lock, claim or cancel.": "Ves su veredicto en Vesting cada vez que bloqueás, reclamás o cancelás.",
  "In progress": "En desarrollo",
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
