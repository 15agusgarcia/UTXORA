// The idea of the project in plain words, with a worked example and what each field means.

export function Overview({ onStart }: { onStart: () => void }) {
  return (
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
