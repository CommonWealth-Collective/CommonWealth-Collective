import document from '../docs/proposed-founding-bylaws.md?raw'
import './TermsPrivacy.css'
import {CompactDisclosure} from './CompactDisclosure'

// The repository draft is the same document published on the site. Render
// only static plain text; no embedded HTML or arbitrary markdown execution.
const sections = document.trim().split(/\n(?=## )/)
const paragraphs = (value: string) => value.trim().split(/\n\n+/)
// Allow only the two known reporting email literals; the rest is plain text.
const reportingEmails = /((?:admin|abuse)@commonwealthcollective\.org)/g
function reportingLinks(text:string) {
  return text.split(reportingEmails).map((part,index)=>
    index % 2 === 1 ? <a key={index} href={'mailto:'+part}>{part}</a> : part
  )
}
export function Bylaws() {
  return <main className="legal-content">
    <div className="legal-updated">PROPOSED FOUNDING BYLAWS · NOT ADOPTED · NO EFFECTIVE DATE</div>
    {paragraphs(sections[0]).slice(2).map((text,i)=><p key={i}>{text}</p>)}
    <CompactDisclosure title="Read all proposed bylaws articles">
    {sections.slice(1).map(section=>{
      const [heading,...body]=section.split('\n')
      return <details className="legal-section compact-legal" key={heading}>
        <summary><h2>{heading.replace(/^## /,'')}</h2></summary>
        <div>{paragraphs(body.join('\n')).map((text,i)=><p key={i}>{reportingLinks(text)}</p>)}</div>
      </details>
    })}
    </CompactDisclosure>
    <p><a href="/membership">Membership</a> · <a href="/about">About the Collective</a> · <a href="/terms-and-privacy">Terms and privacy</a> · <a href="/policies-and-forms">Safety policies and forms</a></p>
  </main>
}
