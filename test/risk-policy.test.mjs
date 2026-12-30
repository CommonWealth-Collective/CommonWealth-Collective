import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { pageForPath, pagePaths } from '../src/lib/routes.ts'
import { riskFormIndex } from '../src/lib/risk-form-index.ts'
const read=p=>readFileSync(new URL('../'+p,import.meta.url),'utf8')
test('risk management document and blank policy forms are public, draft and in the exact build inputs',()=>{
  assert.equal(pageForPath('/policies-and-forms'),'riskPolicies')
  assert.equal(pagePaths.riskPolicies,'/policies-and-forms')
  assert.match(read('src/App.tsx'),/case 'riskPolicies':(?:(?!case ).)*<RiskPolicies\s*\/>/s)
  assert.match(read('src/App.tsx'),/page!=='riskPolicies'/)
  assert.match(read('src/Account.tsx'),/Safety policies and forms/)
  const docs=readdirSync(new URL('../docs/risk-forms/',import.meta.url)).filter(x=>x.endsWith('.md')&&x!=='README.md')
  assert.ok(docs.length>=7,docs.join(', '))
  for(const file of docs){
    assert.match(read('docs/risk-forms/'+file),/DRAFT/i,file)
  }
  for(const file of ['Dockerfile.web','.dockerignore','scripts/package-preview-release.sh']) {
    assert.match(read(file),/docs\/insurance-risk-management-policy\.md/,file)
    assert.match(read(file),/docs\/risk-forms/,file)
  }
  const ui=read('src/RiskPolicies.tsx')
  assert.match(ui,/window\.print\(\)/)
  assert.match(ui,/download=active\.file/)
  assert.doesNotMatch(ui,/dangerouslySetInnerHTML|<form\b|fetch\(/)
})
test('revised acceptance is version-bound, acknowledges safety, and does not waive organizational negligence or bundle media consent',()=>{
  assert.match(read('apps/api/src/community.ts'),/b\?\.riskAcknowledged!==true/)
  assert.match(read('src/App.tsx'),/riskAcknowledged:true/)
  for(const path of ['src/TermsPrivacy.tsx','docs/website-terms-and-privacy.md']){
    const legal=read(path)
    assert.match(legal,/2026-12-30-v8/,path)
    assert.match(legal,/own negligence/,path)
    assert.match(legal,/media consent.{0,35}(?:optional|separate)/i,path)
    assert.match(legal,/24 hours/,path)
  }
  assert.match(read('docs/proposed-founding-bylaws.md'),/Insurance, risk management and operational safeguards/)
})

test('each canonical blank form has an individual public About/footer link',()=>{
  const files=readdirSync(new URL('../docs/risk-forms/',import.meta.url)).filter(x=>x.endsWith('.md')&&x!=='README.md').sort()
  assert.deepEqual(riskFormIndex.map(([id])=>id+'.md').sort(),files)
  assert.equal(new Set(riskFormIndex.map(([id])=>id)).size,files.length)
  assert.match(read('src/App.tsx'),/RiskFormLinks placement="about"/)
  assert.match(read('src/App.tsx'),/RiskFormLinks placement="footer"/)
  assert.match(read('src/RiskFormLinks.tsx'),/pagePaths.riskPolicies\+'#'\+id/)
})


test('risk forms and policy reflect Secretary incident custody, independent reporting and event notice safeguards',()=>{
 const incident=read('docs/risk-forms/07-incident-report.md')
 for(const pattern of [/Secretary is records custodian/,/unimplicated alternate/,/independent investigation/i,/initial review within seven days/,/at least every 30 days/,/statutory inspection rights/]) assert.match(incident,pattern)
 assert.doesNotMatch(incident,/Manager-only follow-up/)
 for(const path of ['docs/risk-forms/01-volunteer-participation.md','docs/risk-forms/04-task-boundaries.md','docs/risk-forms/05-partner-host-mou.md','docs/risk-forms/06-event-participant.md','docs/risk-forms/README.md','docs/insurance-risk-management-policy.md']) assert.match(read(path),/retaliation|independent handler/,path)
 assert.match(read('docs/risk-forms/06-event-participant.md'),/accessible no-recording option/)
})
