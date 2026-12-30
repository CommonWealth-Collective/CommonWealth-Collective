import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { pageForPath, pagePaths } from '../src/lib/routes.ts'
import { proposedMembershipHours, proposedMembershipMinutes, currentAgreementVersion } from '../src/lib/governance.ts'

const read = path => readFileSync(new URL('../'+path,import.meta.url),'utf8')

test('public draft bylaws remain unadopted, bookmarkable, linked, and included in the container',()=>{
  assert.equal(pageForPath('/bylaws'),'bylaws')
  assert.equal(pagePaths.bylaws,'/bylaws')
  assert.match(read('docs/proposed-founding-bylaws.md'),/NOT ADOPTED/)
  assert.match(read('src/Bylaws.tsx'),/proposed-founding-bylaws\.md\?raw/)
  const app=read('src/App.tsx')
  assert.match(app,/case 'bylaws':(?:(?!case ).)*<Bylaws\s*\/>/s)
  assert.ok((app.match(/href=\{pagePaths\.bylaws\}/g)??[]).length>=3)
  assert.match(read('Dockerfile.web'),/COPY docs\/proposed-founding-bylaws\.md/)
  assert.match(read('.dockerignore'),/!docs\/proposed-founding-bylaws\.md/)
})

test('proposed 20-hour target is informational, not an effective policy or membership grant',()=>{
  assert.equal(proposedMembershipHours,20)
  assert.equal(proposedMembershipMinutes,1200)
  assert.match(read('docs/proposed-founding-bylaws.md'),/20 membership-qualifying hours \(1,200 minutes\)/)
  assert.match(read('src/VolunteerWorkspace.tsx'),/draft target only; no membership eligibility is granted/)
  const api=read('apps/api/src/application.ts')
  assert.match(api,/approved_at IS NOT NULL AND effective_from<=current_date/)
  assert.match(api,/membership contribution criteria have not been adopted/)
})

test('material safety terms have matching display, agreement record version and documentation',()=>{
  for(const path of ['src/TermsPrivacy.tsx','docs/website-terms-and-privacy.md','apps/api/src/community.ts']) {
    assert.match(read(path),/2026-12-30-v9/,path)
  }
  const terms=read('src/TermsPrivacy.tsx')
  for(const word of ['Patriarchy','racism','sexism','ableism','homophobia','transphobia','admin@commonwealthcollective.org','negligence','non-waivable duties']) assert.ok(terms.includes(word),word)
})

test('age and residency requirements align across the user agreement, draft bylaws and signup',()=>{
  const bylaws=read('docs/proposed-founding-bylaws.md')
  const terms=read('src/TermsPrivacy.tsx')
  const agreement=read('docs/website-terms-and-privacy.md')
  for(const document of [bylaws,terms,agreement]){
    assert.match(document,/at least 18 years of age/)
    assert.match(document,/(at least 21|minimum age of 21)/)
    assert.match(document,/greater Los Angeles area or elsewhere in Southern California/)
    assert.match(document,/public resources/)
    assert.match(document,/independent/)
  }
  assert.match(read('src/Account.tsx'),/Formal volunteer eligibility: 18\+ and ordinary residence in Southern California/)
  assert.match(bylaws,/including the initial members/)
  assert.match(bylaws,/must follow the fair procedures/)
  assert.match(read('src/App.tsx'),/All members, including founding members, must be at least 21/)
  assert.equal(currentAgreementVersion,'2026-12-30-v9')
  assert.match(read('src/App.tsx'),/r.version!==currentAgreementVersion/)
  assert.match(read('src/App.tsx'),/eligibilityAttested:volunteer==='yes',riskAcknowledged:true/)
  assert.match(read('apps/api/src/community.ts'),/typeof b\?\.eligibilityAttested!=='boolean'/)
})


test('draft bylaws and versioned user agreement include enforceable civil-rights procedures without simulated adoption',()=>{
  const docs=['docs/proposed-founding-bylaws.md','docs/website-terms-and-privacy.md','src/TermsPrivacy.tsx']
  for(const path of docs){
    const text=read(path)
    for(const required of [/discrimination/i,/sexual harassment/i,/retaliation/i,/gender identity/i,/citizenship/i,/primary language/i,/accommodation/i,/unimplicated director/i,/shared (?:administrative )?mailbox/i,/recuse/i,/good-faith/i,/impartial/i,/confidential/i,/legal filing deadlines/i,/statutory/i]) assert.match(text,required,path)
    assert.match(text,/abuse@commonwealthcollective.org/,path)
    assert.match(text,/admin@commonwealthcollective.org/,path)
  }
  const bylaws=read(docs[0])
  assert.match(bylaws,/NOT ADOPTED/)
  assert.match(bylaws,/at least 15 days' prior notice/)
  assert.match(bylaws,/at least five days before/)
  assert.match(bylaws,/President of the organization is also known interchangeably as Manager, Executive Director or Coordinator/)
  assert.match(bylaws,/same person and the same corporate office/)
  assert.match(bylaws,/No Secretary, Treasurer or Chief Financial Officer may concurrently serve as President or Chair/)
  assert.match(bylaws,/elected from the membership by the voting membership/)
  assert.match(read('src/Account.tsx'),/terms-and-privacy#non-discrimination/)
  assert.match(read('src/TermsPrivacy.tsx'),/id="non-discrimination"/)
  assert.match(read('src/TermsPrivacy.tsx'),/https:\/\/calcivilrights\.ca\.gov\/complaintprocess\/how-to-file-a-complaint\//)
  assert.match(read('src/TermsPrivacy.tsx'),/https:\/\/www\.eeoc\.gov\/filing-charge-discrimination/)
  assert.match(read('docs/governance-legal-review.md'),/current common-domain aliases may reach the same inbox/)
  assert.match(read('docs/governance-legal-review.md'),/A public user agreement is not a substitute/)
  assert.match(read('src/Bylaws.tsx'),/reportingLinks\(text\)/)
})


test('proposed quorum, officer duties and transitional board admission preserve legal authority',()=>{
  const bylaws=read('docs/proposed-founding-bylaws.md')
  assert.match(bylaws,/quorum of at least two-thirds of the total voting power, rounded up/)
  assert.match(bylaws,/at least two-thirds of the authorized director seats, rounded up/)
  assert.match(bylaws,/does not replace the affirmative vote thresholds/)
  assert.match(bylaws,/majority of directors present/)
  assert.match(bylaws,/Secretary is responsible for the organization's official records/)
  assert.match(bylaws,/Treasurer \(or Chief Financial Officer\) maintains and oversees the organization's finances under the board's direction/)
  assert.match(bylaws,/does not have unilateral authority to spend/)
  assert.match(bylaws,/board may collectively admit eligible applicants/)
  assert.match(bylaws,/Individual directors have no unilateral admission or role-grant authority/)
  assert.match(bylaws,/majority of the authorized directors confirms/)
  assert.match(bylaws,/member amendment rights|members' lawful authority to amend/)
  assert.match(bylaws,/does not confer any website role/)
  assert.match(read('docs/governance-legal-review.md'),/requires member approval of an amendment that increases it/)
  assert.match(read('src/App.tsx'),/temporary, collective board-admission pathway/)
})


test('director tenure and conditional founding continuity preserve statutory limits and removal rights',()=>{
  const bylaws=read('docs/proposed-founding-bylaws.md')
  assert.match(bylaws,/no limit on successive terms/)
  assert.match(bylaws,/maximum lawful term is four years, renewable by election/)
  assert.match(bylaws,/successor is elected and qualified/)
  assert.match(bylaws,/Statutory removal rights, including removal without cause/)
  assert.match(bylaws,/Founding continuity is a proposed, conditional exception/)
  assert.match(bylaws,/collective designator in a separate designation capacity/)
  assert.match(bylaws,/confirmed by California nonprofit counsel/)
  assert.match(bylaws,/majority of the entire founding board/)
  assert.match(bylaws,/designator's written consent/)
  assert.match(bylaws,/does not preclude legally required action/)
  assert.match(bylaws,/sections 5221, 5223 or 5227/)
  assert.match(bylaws,/if counsel cannot establish/i)
  assert.match(bylaws,/exception shall not take effect/)
})

test('protective restrictions and member decisions preserve due process, independent review and statutory rights',()=>{
  const bylaws=read('docs/proposed-founding-bylaws.md')
  for(const expected of [/duly noticed, quorate member meeting/,/Director removal is a separate governance action/,/Manager may unilaterally restrict discretionary access/,/credible accusation of misconduct presenting a material risk/,/not a finding of guilt/,/within seven days of restriction and at least every 30 days thereafter/,/absence of a meeting or quorum does not establish misconduct/,/at least 15 days' prior notice/,/at least five days before/,/encouraged but not required to attend/,/section 6334/,/must not be used in retaliation/,/This draft authorizes no current access revocation/]) assert.match(bylaws,expected)
  for(const path of ['docs/website-terms-and-privacy.md','src/TermsPrivacy.tsx']){
    const policy=read(path)
    for(const expected of [/immediate, narrowly scoped protective restriction/,/not a finding of misconduct/,/review within seven days and at least every 30 days thereafter/,/Inaction is not a disciplinary decision/,/encouraged, not required, to attend/,/lawful meeting, voting, hearing and inspection rights/,/No access measure may be retaliatory/,/proposed bylaws are not adopted/]) assert.match(policy,expected,path)
  }
  assert.match(read('docs/governance-legal-review.md'),/No API suspension automation or actual discipline follows from the draft/)
})

test('members may shape policy and amend bylaws while the temporary board veto remains limited and relinquishable',()=>{
  const bylaws=read('docs/proposed-founding-bylaws.md')
  for(const expected of [/membership may at any time shape policy and adopt, amend or repeal any portion of the bylaws/,/temporary veto of otherwise discretionary member policy decisions and operational recommendations/,/recorded affirmative vote by a majority of the authorized director seats/,/prompt written notice of the particular decision vetoed/,/Conflicted directors shall disclose and recuse/,/does not apply to adoption, amendment or repeal of bylaws/,/lawful director removal/,/protected whistleblowing/,/review the continued necessity of the special veto at least every 90 days/,/give up the special veto by recorded affirmative vote of a majority of the authorized director seats/,/veto ends upon that relinquishment or an earlier legally effective repeal/,/may not unilaterally restore the special veto/,/confers no current board authority/]) assert.match(bylaws,expected)
  assert.match(read('docs/governance-legal-review.md'),/not a blanket board veto/)
})


test("Secretary maintains confidential incident records without unilateral investigation control",()=>{
  const bylaws=read("docs/proposed-founding-bylaws.md")
  for(const expected of [/keeping the organization's incident records/,/safety incidents, security incidents, misconduct reports/,/any applicable legal preservation requirement/,/need-to-know basis/,/unimplicated alternate records custodian/,/Records custody does not grant unilateral investigation/,/promptly provide incident records and relevant evidence to the Secretary/,/Secretary or unimplicated alternate custodian shall keep the confidential complaint and incident records/]) assert.match(bylaws,expected)
})


test("event recording notice is voluntary, limited and never blanket consent",()=>{
  for(const path of ["docs/proposed-founding-bylaws.md","docs/website-terms-and-privacy.md","src/TermsPrivacy.tsx"]){
    for(const expected of [/conspicuous notice/,/voluntary continued presence and participation/,/incidental nonconfidential photography or video/,/meaningful chance to decline/,/no-recording area or equivalent participation option/,/all parties to a confidential communication/,/parent or legal guardian for minors/,/advertising, fundraising appeals, merchandising/,/blanket permission/]) assert.match(read(path),expected,path)
  }
  assert.match(read("docs/risk-forms/02-media-consent.md"),/Sample conspicuous event notice/)
  assert.match(read("docs/governance-legal-review.md"),/California Penal Code §632/)
})


test('organization contact number is synchronized across public pages, docs and certificate template',()=>{
  for(const path of ['README.md','docs/website-terms-and-privacy.md','src/App.tsx','src/TermsPrivacy.tsx','apps/api/src/certificate.ts']){
    const text=read(path)
    assert.match(text,/\+1 \(213\) 603-9293/,path)
    assert.doesNotMatch(text,/875-1186|12138751186/,path)
  }
  for(const path of ['src/App.tsx','src/TermsPrivacy.tsx']) assert.match(read(path),/tel:\+12136039293/,path)
})


test('the guiding principle in the user agreement is enclosed in quotation marks',()=>{
  for(const path of ['docs/website-terms-and-privacy.md','src/TermsPrivacy.tsx']) assert.match(read(path),/“Be excellent to each other”/,path)
})


test('serious harmful conduct policy is a presumptive but individualized participation standard, not an automatic punishment',()=>{
  for(const path of ['docs/proposed-founding-bylaws.md','docs/website-terms-and-privacy.md','src/TermsPrivacy.tsx']){
    const policy=read(path)
    for(const term of [/domestic battery/,/sexual violence/,/abuse of animals, children, spouses/,/hate crimes/,/abuse by coercive control/,/unlawful discrimination/,/serious interpersonal violent crime/,/material, deliberate misrepresentation/,/fraud or financial crimes/,/crimes against children/,/crimes against humanity/,/reliably substantiated history/,/ordinary answer is no/,/request an exceptional review by the membership/,/truthfully and fully provide relevant information/,/Secretary or unimplicated alternate custodian/,/Do not request sealed/,/No routine background checks/,/protect survivors and witnesses/,/rehabilitation/,/minimum necessary outcome/,/triggers immediate impartial safety triage/,/no accusation alone establishes guilt/,/at least every 30 days thereafter/,/15 days' prior notice/,/at least five days before/,/does not itself suspend an account/]) assert.match(policy,term,path)
  }
  assert.match(read('src/Account.tsx'),/participation review, and volunteer safety and task boundaries/)
  assert.match(read('docs/risk-forms/07-incident-report.md'),/immediate impartial safety triage/)
  assert.match(read('docs/governance-legal-review.md'),/Government Code §12952/)
  assert.match(read('docs/governance-legal-review.md'),/Business and Professions Code §18975/)
})


test('collective stewardship and immediate event removal preserve nonviolence and statutory due process',()=>{
  for(const path of ['docs/proposed-founding-bylaws.md','docs/website-terms-and-privacy.md','src/TermsPrivacy.tsx']){
    const policy=read(path)
    for(const term of [/Collective progress and collective benefit means collective responsibility\./,/speak up when safe/,/No vigilantism, use of force/,/intentional nonconsensual touching/,/animal contrary to its welfare/,/authorized event host or venue official shall ask/,/leave the event, location or function immediately/,/without requiring a prior hearing/,/accidental contact/,/lawful and necessary emergency assistance/,/authorized humane animal care or handling/,/never direct ordinary participants to forcibly remove/,/not a finding of guilt/,/safe and lawful alternative/,/seven-day and 30-day independent reviews/,/15-day notice and five-day hearing/,/prohibit retaliation/]) assert.match(policy,term,path)
  }
  assert.match(read('docs/risk-forms/05-partner-host-mou.md'),/never vigilante force/)
  assert.match(read('docs/risk-forms/06-event-participant.md'),/never vigilante force/)
  assert.match(read('docs/risk-forms/07-incident-report.md'),/authorized event departure request/)
})


test('accessibility commitment is proactive, legally enforceable where applicable and confidential',()=>{
  for(const path of ['docs/proposed-founding-bylaws.md','docs/website-terms-and-privacy.md','src/TermsPrivacy.tsx']){
    const policy=read(path)
    for(const term of [/always do its best to make its spaces/,/physical, sensory, cognitive, communication and digital accessibility/,/every reasonable accommodation we can/,/shall provide reasonable modifications, effective communication and appropriate auxiliary aids/,/Manager \(President, Executive Director or Coordinator\)/,/any individual member, or the assembled membership at a meeting/,/unimplicated director or independent handler/,/no meeting attendance, public disclosure or confrontation is required/,/No retaliation for requesting accommodation/,/never demand unnecessary medical or identity evidence/,/fundamentally alter the service/,/legally recognized undue burden/,/effective lawful alternative/,/Do not impose a disability-related surcharge/i]) assert.match(policy,term,path)
  }
  for(const path of ['docs/risk-forms/04-task-boundaries.md','docs/risk-forms/05-partner-host-mou.md','docs/risk-forms/06-event-participant.md','docs/insurance-risk-management-policy.md']) assert.match(read(path),/reasonable accommodations|reasonable modifications/,path)
  assert.match(read('docs/governance-legal-review.md'),/https:\/\/www\.ada\.gov\/resources\/effective-communication\//)
})


test('zero paid staff and member-selected organizational roles preserve statutory office safeguards',()=>{
  const bylaws=read('docs/proposed-founding-bylaws.md')
  for(const term of [/zero paid employees/,/volunteer members fulfill its organizational roles/,/filled from the voting membership and selected by the voting membership/,/Eligible nonmember volunteers may freely participate/,/renewable one-year terms/,/not exceeding three years/,/Secretary and Treasurer may be held by the same eligible member/,/No Secretary, Treasurer or Chief Financial Officer may concurrently serve as President or Chair/,/board shall record and complete any legally necessary formal corporate acts/,/initial directors, contingent on lawful adoption and member approval/,/actual service and governing law control/]) assert.match(bylaws,term)
  for(const path of ['src/App.tsx','src/People.tsx','src/TermsPrivacy.tsx','docs/website-terms-and-privacy.md','docs/insurance-risk-management-policy.md']) assert.match(read(path),/no paid employees|zero paid employees/,path)
  assert.match(read('docs/governance-legal-review.md'),/U.S. Department of Labor Fact Sheet 14A/)
})
