import { useEffect, useState, type FormEvent } from 'react'
import { api, type Session } from './lib/api'

export const collectiveTemplate = 'https://github.com/CommonWealth-Collective/CommonWealth-Collective'

type Residency = { california_resident: boolean; reported_at: string }
type MembershipStatus = {
  policy: { minimum_collective_minutes: number | null } | null
  qualifyingMinutes: number
  latestApplication: { status: string } | null
  residency: Residency | null
}

export function StartLocalCollective() {
  return <p>Live outside California? You cannot join as a formal member, but you can start your own independent collective wherever you live. Use <a href={collectiveTemplate}>our GitHub repository as a template</a> and adapt the model to the needs and rules of your local community.</p>
}

export function MembershipApplication({ session, onSignIn }: { session: Session | null; onSignIn: () => void }) {
  if (!session) return <section className="callout">
    <h2>California membership</h2>
    <p>Membership is reserved for people aged 21 or older who self-report ordinary residence in California. No government ID, street address, or location tracking is required.</p>
    <StartLocalCollective/>
    <button className="account-submit" type="button" onClick={onSignIn}>SIGN IN TO REVIEW MEMBERSHIP ELIGIBILITY</button>
  </section>
  return <MembershipForm key={session.sub} session={session}/>
}

export function MembershipForm({ session }: { session: Session }) {
  const [data, setData] = useState<MembershipStatus | null>(null)
  const [choice, setChoice] = useState('')
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const [version, setVersion] = useState(0)
  useEffect(() => {
    let active = true
    api<MembershipStatus>(session, '/api/membership/policy').then(value => {
      if (!active) return
      setData(value)
      setChoice(value.residency == null ? '' : value.residency.california_resident ? 'yes' : 'no')
    }).catch(e => { if (active) setMessage(e instanceof Error ? e.message : 'Could not load membership eligibility.') })
    return () => { active = false }
  }, [session, version])

  async function report(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy || !data || (choice !== 'yes' && choice !== 'no')) return
    setBusy(true)
    setMessage('')
    try {
      const result = await api<{ residency: Residency }>(session, '/api/membership/residency', 'PUT', { californiaResident: choice === 'yes' })
      setData({ ...data, residency: result.residency })
      setMessage('Your private residency declaration has been saved.')
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Could not save your declaration.') }
    finally { setBusy(false) }
  }

  async function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy || !eligible) return
    const statement = String(new FormData(event.currentTarget).get('statement') ?? '').trim()
    setBusy(true)
    setMessage('')
    try {
      await api(session, '/api/membership/applications', 'POST', { statement })
      setMessage('Application submitted for governance review. Submission does not grant membership.')
      setVersion(v => v + 1)
    } catch (e) { setMessage(e instanceof Error ? e.message : 'Could not submit your application.') }
    finally { setBusy(false) }
  }

  const resident = data?.residency?.california_resident === true
  const threshold = data?.policy?.minimum_collective_minutes
  const activeApplication = ['submitted','under_review','accepted'].includes(data?.latestApplication?.status ?? '')
  const eligible = Boolean(data && resident && choice === 'yes' && threshold != null && data.qualifyingMinutes >= threshold && !activeApplication)
  return <section className="callout">
    <h2>California residency and application</h2>
    <p>We keep only your yes/no declaration and its date with your private membership records. Please update it if your residence changes. An affirmative self-report is required; it does not establish membership or prove your identity.</p>
    <StartLocalCollective/>
    {!data ? <p role="status">{message || 'Loading your membership eligibility…'}</p> : <>
      <form className="workspace-form" onSubmit={report}>
        <fieldset disabled={busy}>
          <legend>Do you ordinarily reside in California?</legend>
          <label><input type="radio" name="membership_residence" value="yes" checked={choice === 'yes'} onChange={()=>setChoice('yes')} required/> Yes, I ordinarily reside in California.</label>
          <label><input type="radio" name="membership_residence" value="no" checked={choice === 'no'} onChange={()=>setChoice('no')} required/> No, I ordinarily reside outside California.</label>
        </fieldset>
        <button className="account-submit" type="submit" disabled={busy || !choice}>SAVE RESIDENCY DECLARATION</button>
      </form>
      {!resident ? <p><strong>Not eligible to apply:</strong> an affirmative California residency declaration is required.</p> : threshold == null ?
        <p>Contribution criteria have not been formally adopted; applications are not yet open.</p> :
        <p>Qualifying balance: {data.qualifyingMinutes} of {threshold} minutes (manager-reviewed ledger). {data.qualifyingMinutes < threshold && 'You have not yet reached the adopted threshold.'}</p>}
      <p>Membership qualifying time is separate from formal volunteer activity certification. If you are a California resident outside Southern California, contact <a href="mailto:admin@commonwealthcollective.org">the Collective</a> about documented qualifying contributions such as virtual organizing and other participation permitted under the adopted policy.</p>
      {data.latestApplication && <p>Latest application: <strong>{data.latestApplication.status.replace('_',' ')}</strong>. Decisions require separate governance review.</p>}
      {eligible && <form className="workspace-form" onSubmit={apply}>
        <label>Membership application statement<textarea name="statement" required minLength={10} maxLength={5000} disabled={busy}/></label>
        <button className="account-submit" disabled={busy} type="submit">SUBMIT MEMBERSHIP APPLICATION</button>
      </form>}
      {message && <p role="status">{message}</p>}
    </>}
  </section>
}
