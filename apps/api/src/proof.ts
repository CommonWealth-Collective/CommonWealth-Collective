import { kmsAgent } from './kms-agent.js'
import { createHash } from 'node:crypto'
import { KMSClient, GetPublicKeyCommand, SignCommand, VerifyCommand } from '@aws-sdk/client-kms'
import QRCode from 'qrcode'
import { certificateDocument } from './certificate.js'

const kms = new KMSClient({ requestHandler: { httpsAgent: kmsAgent() } })

type CertificateProofRow = Parameters<typeof certificateDocument>[0] & {
  total_minutes: number
  activity_count: number
}

/**
 * Construct a new immutable proof from the already-reviewed certificate row.
 * The caller owns issuance authorization and the transaction; this helper
 * only renders, signs and verifies the exact document bytes.
 */
export async function signProof(
  row: CertificateProofRow,
  month: string,
  image: string,
  key: string | undefined,
  client = kms,
) {
  // An alias could be repointed after issuance. Record an immutable key ARN
  // and verify that KMS actually resolved it to the required signing key.
  if (!key || !/^arn:aws:kms:[a-z0-9-]+:\d{12}:key\/[a-f0-9-]{36}$/.test(key))
    throw Error('Immutable certificate key ARN required')
  const publicKey = await client.send(new GetPublicKeyCommand({ KeyId: key }))
  if (publicKey.KeySpec !== 'ML_DSA_87' || publicKey.KeyId !== key)
    throw Error('ML-DSA-87 key required')

  const statusUrl = 'https://commonwealthcollective.org/api/public/certificates/' + row.id
  const qrImage = await QRCode.toDataURL(statusUrl)

  // The v1 claims array has a fixed field order and uses integer minutes.
  // Do not reserialize it, reformat the rendered HTML, or normalize the line
  // endings of an issued document: the proof covers those exact UTF-8 bytes.
  const claims = JSON.stringify([
    'cw-v1',
    row.id,
    new Date(row.issued_at).toISOString(),
    month,
    row.total_minutes,
    row.activity_count,
    row.certification_statement,
    row.signer_name,
    row.signer_title,
    key,
  ])
  const unsignedDocument = certificateDocument(row, image).replace('</main>',
    '<a href="' + statusUrl + '"><img alt="Check certificate status" src="' + qrImage + '">Check certificate status</a></main>') +
    '<!--CW1 ' + Buffer.from(claims).toString('base64') + '-->'
  const digest = createHash('sha384').update(unsignedDocument).digest('hex')
  const signingRequest = {
    KeyId: key,
    SigningAlgorithm: 'ML_DSA_SHAKE_256',
    MessageType: 'RAW',
    Message: Buffer.from('CommonWealth certificate v1 SHA384 ' + digest),
  } as const

  // A failed signing or immediate verification must not produce an issued
  // document. Older stored proofs remain byte-for-byte unchanged.
  const signed = await client.send(new SignCommand(signingRequest))
  if (!signed.Signature || signed.KeyId !== key) throw Error('Unexpected certificate signer')
  const verified = await client.send(new VerifyCommand({ ...signingRequest, Signature: signed.Signature }))
  if (!verified.SignatureValid) throw Error('Invalid certificate signature')

  return {
    document: unsignedDocument + '<!--ML-DSA-87 ' + Buffer.from(signed.Signature).toString('base64') + '-->',
    digest,
    key,
  }
}
