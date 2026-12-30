import { test, expect } from '@playwright/test'

test('public membership page directs non-Californians to the template without signing in',async({page})=>{
  await page.goto('http://127.0.0.1:4173/membership')
  await expect(page.getByText(/Live outside California\?/)).toBeVisible()
  await expect(page.getByRole('link',{name:'our GitHub repository as a template'})).toHaveAttribute('href','https://github.com/CommonWealth-Collective/CommonWealth-Collective')
  await expect(page.getByRole('button',{name:'SIGN IN TO REVIEW MEMBERSHIP ELIGIBILITY'})).toBeVisible()
})

test('membership form requires a saved affirmative California declaration',async({page})=>{
  let resident:boolean|null=null
  let applied=false
  const status=()=>({policy:{minimum_collective_minutes:60},qualifyingMinutes:60,latestApplication:applied?{status:'submitted'}:null,residency:resident==null?null:{california_resident:resident,reported_at:'2026-12-29T00:00:00Z'}})
  await page.route('**/api/membership/policy',route=>route.fulfill({json:status()}))
  await page.route('**/api/membership/residency',route=>{
    expect(route.request().method()).toBe('PUT')
    resident=route.request().postDataJSON().californiaResident
    return route.fulfill({json:{residency:status().residency}})
  })
  await page.route('**/api/membership/applications',route=>{
    expect(route.request().method()).toBe('POST')
    expect(resident).toBe(true)
    applied=true
    return route.fulfill({json:{application:{status:'submitted'}}})
  })
  await page.goto('http://127.0.0.1:4175/e2e/fixtures/workspace.html?view=membership')
  const submit=page.getByRole('button',{name:'SUBMIT MEMBERSHIP APPLICATION'})
  const save=page.getByRole('button',{name:'SAVE RESIDENCY DECLARATION'})
  await expect(save).toBeDisabled()
  await expect(submit).toHaveCount(0)
  await page.getByRole('radio',{name:'No, I ordinarily reside outside California.'}).check()
  await save.click()
  await expect(page.getByText('Your private residency declaration has been saved.')).toBeVisible()
  await expect(submit).toHaveCount(0)
  await page.getByRole('radio',{name:'Yes, I ordinarily reside in California.'}).check()
  await expect(submit).toHaveCount(0)
  await save.click()
  await expect(submit).toBeVisible()
  await page.getByLabel('Membership application statement').fill('Synthetic application for the browser test.')
  await submit.click()
  await expect(page.getByText(/Latest application:/)).toContainText('submitted')
  await expect(submit).toHaveCount(0)
})
