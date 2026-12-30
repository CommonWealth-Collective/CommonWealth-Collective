import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { test } from 'node:test'
import { PGlite } from '@electric-sql/pglite'
import { pgcrypto } from '@electric-sql/pglite/contrib/pgcrypto'
import type { Pool } from 'pg'
import { buildApp } from '../src/application.js'

test('California residency gates new membership applications, decisions and role grants without revoking legacy records', async t => {
  const db = new PGlite({ extensions:{pgcrypto} })
  const root = new URL('../../../database/aurora/',import.meta.url)
  const apply = (name:string)=>db.exec(readFileSync(new URL(name,root),'utf8'))
  const migrations=readdirSync(root).filter(f=>f.endsWith('.sql')).sort()
  await db.exec('CREATE ROLE rds_iam NOLOGIN')
  for (const file of migrations.filter(n=>n<'019')) await apply(file)
  const statement='A synthetic membership application.'
  // Seed existing data before the additive migration; it must survive intact.
  await db.exec(`
    INSERT INTO app_users(cognito_sub,display_name) VALUES ('legacy','Legacy member'),('manager','Manager'),('north','Northern California'),('outside','Outside California'),('unknown','Unknown residency');
    INSERT INTO member_roles(user_id,role) SELECT id,'member' FROM app_users WHERE cognito_sub='legacy';
    INSERT INTO member_roles(user_id,role) SELECT id,'manager' FROM app_users WHERE cognito_sub='manager';
    INSERT INTO membership_applications(applicant_id,statement,status,submitted_at)
      SELECT id,'Existing application','submitted',now() FROM app_users WHERE cognito_sub='legacy';
    INSERT INTO membership_policy_versions(version,minimum_collective_minutes,effective_from,approved_at,approved_by,policy_text)
      SELECT 1,60,current_date,now(),id,'Synthetic approved policy' FROM app_users WHERE cognito_sub='manager';
  `)
  await apply('019_membership_residency.sql')
  assert.equal((await db.query("SELECT 1 FROM member_roles WHERE role='member'")).rows.length,1)
  assert.equal((await db.query("SELECT 1 FROM membership_applications WHERE status='submitted'")).rows.length,1)
  assert.equal((await db.query("SELECT 1 FROM membership_residency")).rows.length,0)
  await assert.rejects(db.exec("INSERT INTO member_roles(user_id,role) SELECT id,'member' FROM app_users WHERE cognito_sub='unknown'"),/California residency/)
  await assert.rejects(db.exec("UPDATE membership_applications SET status='accepted',decided_at=now()"),/California residency/)
  await db.exec('SET ROLE cw_api')
  const connection={query:db.query.bind(db),release(){}}
  const pool={...connection,async connect(){return connection}} as unknown as Pool
  const verify=async(token?:string)=>{
    if(!token||!['manager','legacy','north','outside','unknown'].includes(token))throw Error('unauthorized')
    return {sub:token}
  }
  const site=await buildApp(pool,verify,{LOG_LEVEL:'silent',API_SURFACE:'public',DEPLOYMENT_ENVIRONMENT:'test'})
  const admin=await buildApp(pool,verify,{LOG_LEVEL:'silent',API_SURFACE:'private',DEPLOYMENT_ENVIRONMENT:'test'})
  t.after(async()=>{await site.close();await admin.close();await db.close()})
  async function call(who:string,url:string,status:number,method:'GET'|'PUT'|'POST'='GET',payload?:object,app=site){
    const response=await app.inject({method,url,headers:{authorization:who},payload})
    assert.equal(response.statusCode,status,method+' '+url+' '+response.body)
    return response.body?response.json():null
  }
  for(const user of ['north','outside','unknown','legacy']){
    const a=await call(user,'/api/agreements',200)
    await call(user,'/api/agreements',200,'POST',{version:a.version,accepted:true,eligibilityAttested:false,riskAcknowledged:true})
  }
  // New membership-only account need not falsely claim Southern California
  // volunteer eligibility; formal logging remains unavailable to that account.
  const notVolunteer=await call('north','/api/activities',409,'POST',{title:'Not a formal volunteer'})
  assert.match(notVolunteer.error,/Formal volunteering/)
  await call('north','/api/activities/00000000-0000-0000-0000-000000000001/attest',409,'POST',{})
  const policy='/api/membership/policy', residency='/api/membership/residency', applications='/api/membership/applications'
  assert.equal((await call('unknown',policy,200)).residency,null)
  await call('outside',residency,400,'PUT',{californiaResident:'true'})
  await call('outside',residency,200,'PUT',{californiaResident:false})
  await call('north',residency,200,'PUT',{californiaResident:true})
  assert.equal((await call('north',policy,200)).residency.california_resident,true)
  assert.equal((await call('outside',policy,200)).residency.california_resident,false)
  assert.equal((await call('unknown',policy,200)).residency,null)
  for(const user of ['outside','unknown']){
    const blocked=await call(user,applications,409,'POST',{statement})
    assert.match(blocked.error,/California residency declaration/)
    assert.match(blocked.error,/github.com\/CommonWealth-Collective\/CommonWealth-Collective/)
  }
  await call('north',applications,409,'POST',{statement})
  // A manager can record documented qualifying time without an activity
  // certification: remote or other policy-permitted participation is possible.
  const directory=await call('manager','/api/admin/members',200,'GET',undefined,admin)
  const getId=(name:string)=>directory.members.find((m:any)=>m.display_name===name).id
  assert.equal(directory.members.find((m:any)=>m.display_name==='Legacy member').is_member,true)
  assert.equal(directory.members.find((m:any)=>m.display_name==='Legacy member').california_resident,null)
  for(const name of ['Northern California','Outside California','Unknown residency']){
    await call('manager','/api/admin/membership-ledger',201,'POST',{user_id:getId(name),minutes:60,reason:'Synthetic approved documented virtual organizing'},admin)
  }
  await call('outside',applications,409,'POST',{statement})
  await call('unknown',applications,409,'POST',{statement})
  const added=await call('north',applications,201,'POST',{statement})
  assert.equal(added.application.status,'submitted')
  await call('north',applications,409,'POST',{statement})
  const dashboard=await call('manager','/api/admin/dashboard',200,'GET',undefined,admin)
  assert.deepEqual(dashboard.membershipEligibleToApply.map((row:any)=>row.display_name),['Northern California'])
  const queue=await call('manager','/api/admin/membership/applications',200,'GET',undefined,admin)
  assert.equal(queue.applications.find((a:any)=>a.display_name==='Northern California').california_resident,true)
  assert.equal(queue.applications.find((a:any)=>a.display_name==='Legacy member').california_resident,null)
  await call('north','/api/admin/members',404)
  await call('north','/api/admin/members',403,'GET',undefined,admin)
  await call('north',residency,200,'PUT',{californiaResident:false})
  await db.exec('RESET ROLE')
  // Privileged decision path and role grants fail closed after a changed self-report.
  await assert.rejects(db.query("UPDATE membership_applications SET status='accepted',decided_at=now() WHERE id=$1",[added.application.id]),/California residency/)
  await assert.rejects(db.query("INSERT INTO member_roles(user_id,role) VALUES($1,'member')",[getId('Northern California')]),/California residency/)
  await assert.rejects(db.query("INSERT INTO membership_applications(applicant_id,statement,status) VALUES($1,$2,'submitted')",[getId('Outside California'),statement]),/California residency/)
  await db.exec('SET ROLE cw_api')
  await call('north',residency,200,'PUT',{californiaResident:true})
  await db.exec('RESET ROLE')
  await db.query("UPDATE membership_applications SET status='accepted',decided_at=now() WHERE id=$1",[added.application.id])
  await db.query("INSERT INTO member_roles(user_id,role) VALUES($1,'member')",[getId('Northern California')])
  await db.exec('SET ROLE cw_api')
  await call('north',residency,200,'PUT',{californiaResident:false})
  // Do not erase or silently revoke existing membership; expose for review.
  const finalDirectory=await call('manager','/api/admin/members',200,'GET',undefined,admin)
  assert.equal(finalDirectory.members.find((m:any)=>m.display_name==='Northern California').is_member,true)
  assert.equal(finalDirectory.members.find((m:any)=>m.display_name==='Northern California').california_resident,false)
  await db.exec('RESET ROLE')
  assert.equal((await db.query("SELECT 1 FROM member_roles WHERE role='member'")).rows.length,2)
  assert.equal((await db.query("SELECT 1 FROM membership_applications WHERE status='accepted'")).rows.length,1)
})
