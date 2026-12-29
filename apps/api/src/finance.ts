export const fundingCategories = [
  'donations', 'grants', 'dues', 'founder contributions', 'other funding',
] as const
export const expenseCategories = [
  'formation and regulatory', 'hosting and domains', 'infrastructure',
  'registered agent', 'bookkeeping', 'phone and email', 'data archiving',
  'promotional materials', 'community programs', 'other expenses',
] as const

export const validFinanceMonth = (value: unknown): value is string =>
  typeof value === 'string' && /^20\d{2}-(0[1-9]|1[0-2])$/.test(value)

/**
 * Validate a proposed ledger row, not its approval or publication. The route
 * enforces who may write; the separate review flow controls public visibility.
 */
export function financialDraft(input: unknown, isTest: boolean) {
  if (!input || typeof input !== 'object') return null
  const draft = input as Record<string, unknown>
  if (isTest && draft.synthetic !== true) return null

  // The exact YYYY-MM-DD value must round-trip; the JS Date constructor can
  // otherwise normalize invalid dates such as the 31st of a short month.
  if (typeof draft.transaction_date !== 'string' || !/^20\d{2}-\d{2}-\d{2}$/.test(draft.transaction_date))
    return null
  const date = new Date(draft.transaction_date + 'T00:00:00Z')
  if (!Number.isFinite(date.getTime()) ||
      date.toISOString().slice(0, 10) !== draft.transaction_date || date.getTime() > Date.now())
    return null

  if (draft.kind !== 'funding' && draft.kind !== 'expense') return null
  const choices: readonly string[] = draft.kind === 'funding' ? fundingCategories : expenseCategories
  if (typeof draft.category !== 'string' || !choices.includes(draft.category)) return null

  // Carry positive cents as an integer string. No floating-point arithmetic
  // or locale-dependent decimal parsing belongs in the stored ledger.
  if (typeof draft.amount_cents !== 'string' || !/^[1-9][0-9]{0,11}$/.test(draft.amount_cents))
    return null

  const safeText = (value: unknown, max: number) =>
    typeof value === 'string' && value.trim().length > 0 && value.trim().length <= max &&
      !value.includes('\0') ? value.trim() : null
  const label = safeText(draft.source_label, 160)
  const description = safeText(draft.description, 2000)
  if (!label || !description) return null
  return {
    transaction_date: draft.transaction_date,
    kind: draft.kind,
    amount_cents: draft.amount_cents,
    category: draft.category,
    source_label: label,
    description,
  }
}
