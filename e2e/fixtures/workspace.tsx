// Only the loopback browser test server serves this fixture. The normal
// Vite production entry and container image never import or ship it.
import React from 'react'
import {createRoot} from 'react-dom/client'
import {VolunteerProfile} from '../../src/VolunteerWorkspace'
import {CommunityForum} from '../../src/CommunityForum'
import {MembershipForm} from '../../src/MembershipApplication'
import '../../src/styles.css'
import '../../src/CompactLayout.css'

const session={email:'synthetic@example.invalid',sub:'synthetic-test-subject',accessToken:'synthetic-test-token',reportedName:'Synthetic Volunteer'}
const view=new URLSearchParams(window.location.search).get('view')
createRoot(document.getElementById('root')!).render(view==='forum'?<CommunityForum session={session}/>:view==='membership'?<MembershipForm session={session}/>:<VolunteerProfile session={session}/>)
