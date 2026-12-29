import { kmsAgent } from './kms-agent.js'
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { KMSClient, GenerateDataKeyCommand, DecryptCommand } from '@aws-sdk/client-kms'

const kms = new KMSClient({ requestHandler: { httpsAgent: kmsAgent() } })
const contactFields = ['contact_email', 'contact_phone', 'contact_website'] as const
type Contact = Partial<Record<typeof contactFields[number], string | null>>

// The envelope is a stored format, not just an implementation detail. Keep the
// field order, prefix, component order and owner-bound context stable for v1.
const prefix = 'cw:v1:'
const ownerEncryptionContext = (id: string) => ({ purpose: 'volunteer-contact-v1', owner: id })

// KMS generates a new data key per profile revision. Only the wrapped key is
// persisted. The envelope occupies contact_email; the other columns must be
// null so no plaintext copy of the profile survives beside the ciphertext.
export async function seal(id: string, input: Contact, env: NodeJS.ProcessEnv, client = kms) {
  const values = contactFields.map(field => input[field] ?? null)
  if (!env.CONTACT_KEY_ARN) {
    // This compatibility path is for unencrypted synthetic fixtures only.
    if (env.DEPLOYMENT_ENVIRONMENT !== 'test' || values.some(value => value?.startsWith(prefix)))
      throw Error('Contact encryption unavailable')
    return values
  }

  const { Plaintext, CiphertextBlob } = await client.send(new GenerateDataKeyCommand({
    KeyId: env.CONTACT_KEY_ARN,
    KeySpec: 'AES_256',
    EncryptionContext: ownerEncryptionContext(id),
  }))
  if (!Plaintext || !CiphertextBlob) throw Error('Data key unavailable')

  try {
    const iv = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', Plaintext, iv)
    cipher.setAAD(Buffer.from('cw:v1:' + id))
    const ciphertext = Buffer.concat([cipher.update(JSON.stringify(values)), cipher.final()])
    const envelope = [CiphertextBlob, iv, ciphertext, cipher.getAuthTag()]
      .map(value => Buffer.from(value).toString('base64'))
      .join('.')
    return [prefix + envelope, null, null]
  } finally {
    Plaintext.fill(0)
  }
}

export async function openContact(id: string, row: Contact | undefined, env: NodeJS.ProcessEnv, client = kms) {
  if (!row) return null

  // Do not quietly accept legacy plaintext once encryption is required. The
  // temporary migration flag and isolated test mode are explicit exceptions.
  if (!row.contact_email?.startsWith(prefix)) {
    if (contactFields.some(field => row[field] != null) &&
        env.DEPLOYMENT_ENVIRONMENT !== 'test' && env.CONTACT_MIGRATION_READ !== 'true')
      throw Error('Contact migration required')
    return row
  }

  const [wrappedKey, iv, ciphertext, tag, ...extra] = row.contact_email
    .slice(prefix.length)
    .split('.')
    .map(value => Buffer.from(value, 'base64'))
  if (!wrappedKey || !iv || iv.length !== 12 || !ciphertext || !tag || tag.length !== 16 ||
      extra.length || row.contact_phone || row.contact_website)
    throw Error('Invalid encrypted contact')

  // Rotation permits explicitly configured previous keys to decrypt old
  // records. The returned key ID and KMS owner context are both checked; AES
  // authentication separately binds the ciphertext to the same profile ID.
  const allowedKeys = [env.CONTACT_KEY_ARN, ...(env.CONTACT_PREVIOUS_KEY_ARNS ?? '').split(',')].filter(Boolean)
  if (!allowedKeys.length) throw Error('Contact decryption unavailable')
  const { Plaintext, KeyId } = await client.send(new DecryptCommand({
    CiphertextBlob: wrappedKey,
    EncryptionContext: ownerEncryptionContext(id),
  }))
  if (!Plaintext) throw Error('Data key unavailable')

  try {
    if (!KeyId || !allowedKeys.includes(KeyId)) throw Error('Untrusted contact key')
    const cipher = createDecipheriv('aes-256-gcm', Plaintext, iv)
    cipher.setAAD(Buffer.from('cw:v1:' + id))
    cipher.setAuthTag(tag)
    const values = JSON.parse(Buffer.concat([cipher.update(ciphertext), cipher.final()]).toString())
    contactFields.forEach((field, index) => { row[field] = values[index] })
    return row
  } finally {
    Plaintext.fill(0)
  }
}
