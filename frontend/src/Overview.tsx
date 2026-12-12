// The idea of the project in plain words, with a worked example and what each field means.
// Written out in full for each language, since the text carries inline markup.

import { useLang } from "./i18n.js";

export function Overview({ onStart }: { onStart: () => void }) {
  const { lang } = useLang();
  return lang === "es" ? (
    <>
      <section>
        <h3>¿Qué es UTXORA?</h3>
        <p>
          Una forma de <strong>bloquear plata para alguien y liberarla de a poco</strong>, en Cardano. Se llama
          vesting: pensalo como un sueldo o una beca que se paga con el tiempo en vez de todo junto.
        </p>
        <p>
          Lo que lo hace distinto es la seguridad. El contrato se puede <strong>pausar</strong> en una emergencia,
          cada transacción la revisa el <strong>Security Gate</strong> antes de que la firmes, y una herramienta
          llamada <strong>Sentinel</strong> lo ataca todo el tiempo para demostrar que aguanta.
        </p>
      </section>

      <section>
        <h3>Un ejemplo</h3>
        <p>
          Ana quiere darle a Bruno <strong>100 tADA</strong>, pagados durante <strong>60 minutos</strong>.
        </p>
        <ol className="story">
          <li>Ana bloquea 100 tADA en el contrato y pone a Bruno como beneficiario.</li>
          <li>A los 30 minutos ya se liberaron 50 tADA. Bruno puede reclamarlos.</li>
          <li>A los 60 minutos los 100 son de él. Lo que no haya reclamado sigue disponible para él.</li>
          <li>
            Si Bruno nunca aparece, Ana puede recuperar lo que quede una vez pasado el tiempo de recuperación, así
            que la plata nunca se pierde.
          </li>
        </ol>
      </section>

      <section>
        <h3>Quién hace qué</h3>
        <dl className="roles">
          <dt>Quien bloquea</dt>
          <dd>La persona que bloquea los fondos (Ana). Puede recuperar lo que quede pasado el tiempo de recuperación.</dd>
          <dt>Beneficiario</dt>
          <dd>La persona que los recibe (Bruno). Puede reclamar lo que ya se liberó.</dd>
          <dt>Administrador</dt>
          <dd>Quien desplegó el protocolo. Es la única que puede pausarlo, lo que congela todo reclamo y cancelación.</dd>
        </dl>
      </section>

      <section>
        <h3>Qué poner al bloquear fondos</h3>
        <dl className="roles">
          <dt>Beneficiario</dt>
          <dd>
            La dirección (empieza con <code>addr_test1…</code>) de quien va a recibir los fondos. Dejalo vacío para
            bloquear para vos misma, que es la forma más fácil de probar.
          </dd>
          <dt>Monto</dt>
          <dd>Cuántos tADA bloquear, mínimo 2. Probá con 10. Los tADA son monedas de prueba sin valor real.</dd>
          <dt>Tiempo de vesting</dt>
          <dd>Minutos hasta que todo esté disponible. Con 60, cada 6 minutos se libera cerca de 1 de cada 10 tADA.</dd>
          <dt>Tiempo de recuperación</dt>
          <dd>
            Minutos después del final en que quien bloqueó puede recuperar lo no reclamado. 1440 son 24 horas. Para
            probar una cancelación rápido, usá 1.
          </dd>
        </dl>
      </section>

      <div className="actions">
        <button className="primary" onClick={onStart}>
          Empezar con Vesting →
        </button>
      </div>
    </>
  ) : (
    <>
      <section>
        <h3>What is UTXORA?</h3>
        <p>
          A way to <strong>lock money for someone and release it little by little</strong>, on Cardano. It is called
          vesting: think of a salary or a grant that is paid out over time instead of all at once.
        </p>
        <p>
          What makes it different is security. The contract can be <strong>paused</strong> in an emergency, every
          transaction is checked by the <strong>Security Gate</strong> before you sign it, and a tool called{" "}
          <strong>Sentinel</strong> keeps attacking the contract to prove it holds.
        </p>
      </section>

      <section>
        <h3>An example</h3>
        <p>
          Ana wants to give Bruno <strong>100 tADA</strong>, paid over <strong>60 minutes</strong>.
        </p>
        <ol className="story">
          <li>Ana locks 100 tADA in the contract and names Bruno as the beneficiary.</li>
          <li>After 30 minutes, 50 tADA have vested. Bruno can claim them.</li>
          <li>After 60 minutes, all 100 are his. Whatever he has not claimed stays available to him.</li>
          <li>
            If Bruno never shows up, Ana can take back what is left once the recovery time has passed, so the money
            is never lost.
          </li>
        </ol>
      </section>

      <section>
        <h3>Who does what</h3>
        <dl className="roles">
          <dt>Locker</dt>
          <dd>The person who locks the funds (Ana). Can recover what is left after the recovery time.</dd>
          <dt>Beneficiary</dt>
          <dd>The person who receives them (Bruno). Can claim what has vested.</dd>
          <dt>Administrator</dt>
          <dd>Whoever deployed the protocol. The only one who can pause it, which freezes every claim and cancel.</dd>
        </dl>
      </section>

      <section>
        <h3>What to enter when you lock funds</h3>
        <dl className="roles">
          <dt>Beneficiary</dt>
          <dd>
            The address (starts with <code>addr_test1…</code>) of who will receive the funds. Leave it empty to lock
            for yourself, which is the easiest way to try it.
          </dd>
          <dt>Amount</dt>
          <dd>How many tADA to lock, at least 2. Try 10. tADA are test coins with no real value.</dd>
          <dt>Vesting time</dt>
          <dd>Minutes until everything is available. With 60, about 1 tADA of every 10 becomes claimable every 6 minutes.</dd>
          <dt>Recovery time</dt>
          <dd>
            Minutes after the end when the locker can take back anything unclaimed. 1440 is 24 hours. To test a cancel
            quickly, use 1.
          </dd>
        </dl>
      </section>

      <div className="actions">
        <button className="primary" onClick={onStart}>
          Start with Vesting →
        </button>
      </div>
    </>
  );
}
