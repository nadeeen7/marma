import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, Download, Play, RefreshCw, Repeat2, ThumbsDown, ThumbsUp } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'

import { DiffViewer } from '@/components/DiffViewer'
import { HttpViewer } from '@/components/HttpViewer'
import { SeverityBadge } from '@/components/SeverityBadge'
import { Skeleton } from '@/components/Skeleton'
import { StatusBadge } from '@/components/StatusBadge'
import { useToast } from '@/components/ToastProvider'
import { Button } from '@/components/ui/button'
import {
  api,
  type AIExplanationResponse,
  type AIFixPatchResponse,
  type FindingStatus,
  type HttpResponseSummary,
} from '@/lib/api'
import { cn } from '@/lib/utils'

const FINDING_STATUSES: Array<{ value: FindingStatus; label: string }> = [
  { value: 'open', label: 'Open' },
  { value: 'fixed', label: 'Fixed' },
  { value: 'accepted', label: 'Accepted' },
  { value: 'false_positive', label: 'False Positive' },
]

type EvidenceTab = 'request' | 'response' | 'diff'
type DetailTab = 'evidence' | 'explanation' | 'fix'

export function FindingDetailPage() {
  const { findingId = '' } = useParams()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const { pushToast } = useToast()

  const [detailTab, setDetailTab] = useState<DetailTab>('evidence')
  const [evidenceIndex, setEvidenceIndex] = useState(0)
  const [evidenceTab, setEvidenceTab] = useState<EvidenceTab>('request')
  const [replayResponse, setReplayResponse] = useState<HttpResponseSummary | null>(null)
  const [aiResult, setAiResult] = useState<AIExplanationResponse | null>(null)
  const [aiFeedback, setAiFeedback] = useState<boolean | null>(null)
  const [explainJobId, setExplainJobId] = useState<string | null>(null)
  const [explainError, setExplainError] = useState<string | null>(null)
  const [fixResult, setFixResult] = useState<AIFixPatchResponse | null>(null)
  const [fixJobId, setFixJobId] = useState<string | null>(null)
  const [fixError, setFixError] = useState<string | null>(null)

  const findingQuery = useQuery({
    queryKey: ['finding', findingId],
    queryFn: () => api.getFinding(findingId),
    enabled: Boolean(findingId),
  })

  const statusMutation = useMutation({
    mutationFn: (nextStatus: FindingStatus) => api.updateFindingStatus(findingId, nextStatus),
    onSuccess: (updated) => {
      void queryClient.invalidateQueries({ queryKey: ['finding', findingId] })
      void queryClient.invalidateQueries({ queryKey: ['findings'] })
      pushToast({
        title: 'Finding status updated',
        description: `Marked as ${updated.status.replace('_', ' ')}.`,
        variant: 'success',
      })
    },
  })

  const replayMutation = useMutation({
    mutationFn: (ev: {
      scan_id: string
      method: string
      url: string
      headers: Record<string, string>
      body: string | null
    }) => {
      const safeHeaders = Object.fromEntries(
        Object.entries(ev.headers).filter(([, value]) => value !== '[REDACTED]'),
      )
      return api.sendRepeaterRequest({
        scan_id: ev.scan_id,
        method: ev.method,
        url: ev.url,
        headers: safeHeaders,
        body: ev.body,
      })
    },
    onSuccess: (res) => {
      setReplayResponse(res)
      pushToast({
        title: 'Request replayed',
        description: `HTTP ${res.response_status ?? '---'} (${res.response_time_ms ?? 0} ms)`,
        variant: 'success',
      })
    },
  })

  const explainMutation = useMutation({
    mutationFn: () => {
      setExplainError(null)
      return api.startExplainJob(findingId)
    },
    onSuccess: (job) => {
      if (job.status === 'completed' && job.result) {
        setAiResult(job.result)
        setAiFeedback(job.result.helpful)
        setExplainJobId(null)
        void queryClient.invalidateQueries({ queryKey: ['finding', findingId] })
      } else if (job.status === 'failed') {
        setExplainError(job.error ?? 'AI explanation failed.')
        setExplainJobId(null)
      } else {
        setExplainJobId(job.job_id)
      }
    },
    onError: (err) => {
      setExplainError(err instanceof Error ? err.message : 'Failed to start AI explanation.')
    },
  })

  const explainJobQuery = useQuery({
    queryKey: ['explain-job', findingId, explainJobId],
    queryFn: async () => {
      const job = await api.getExplainJob(findingId, explainJobId!)
      if (job.status === 'completed') {
        void queryClient.invalidateQueries({ queryKey: ['finding', findingId] })
      }
      return job
    },
    enabled: Boolean(findingId && explainJobId),
    refetchInterval: (q) => {
      const status = q.state.data?.status
      return status === 'completed' || status === 'failed' ? false : 800
    },
  })

  const feedbackMutation = useMutation({
    mutationFn: (helpful: boolean) => api.submitExplainFeedback(findingId, helpful),
    onSuccess: (res) => {
      setAiFeedback(res.helpful)
      pushToast({ title: 'Feedback recorded', variant: 'success' })
    },
  })

  const fixPatchMutation = useMutation({
    mutationFn: () => {
      setFixError(null)
      return api.startFixPatchJob(findingId)
    },
    onSuccess: (job) => {
      if (job.status === 'completed' && job.result) {
        setFixResult(job.result)
        setFixJobId(null)
        void queryClient.invalidateQueries({ queryKey: ['finding', findingId] })
      } else if (job.status === 'failed') {
        setFixError(job.error ?? 'AI fix-patch generation failed.')
        setFixJobId(null)
      } else {
        setFixJobId(job.job_id)
      }
    },
    onError: (err) => {
      setFixError(err instanceof Error ? err.message : 'Failed to start AI fix-patch job.')
    },
  })

  const fixJobQuery = useQuery({
    queryKey: ['fix-job', findingId, fixJobId],
    queryFn: async () => {
      const job = await api.getFixPatchJob(findingId, fixJobId!)
      if (job.status === 'completed') {
        void queryClient.invalidateQueries({ queryKey: ['finding', findingId] })
      }
      return job
    },
    enabled: Boolean(findingId && fixJobId),
    refetchInterval: (q) => {
      const status = q.state.data?.status
      return status === 'completed' || status === 'failed' ? false : 800
    },
  })

  const explainJob = explainJobQuery.data
  const isExplainRunning =
    explainMutation.isPending ||
    (Boolean(explainJobId) && explainJob?.status !== 'completed' && explainJob?.status !== 'failed')
  const explainStage = explainJob?.stage ?? 'Analyzing redacted finding evidence with local AI…'
  const activeExplainError =
    explainError ??
    (explainJob?.status === 'failed' ? (explainJob.error ?? 'AI explanation failed.') : null)
  const completedExplainFromJob = explainJob?.status === 'completed' ? explainJob.result : null

  const fixJob = fixJobQuery.data
  const isFixRunning =
    fixPatchMutation.isPending ||
    (Boolean(fixJobId) && fixJob?.status !== 'completed' && fixJob?.status !== 'failed')
  const fixStage = fixJob?.stage ?? 'Generating minimal diff patch with AI…'
  const activeFixError =
    fixError ??
    (fixJob?.status === 'failed' ? (fixJob.error ?? 'AI fix-patch generation failed.') : null)
  const completedFixFromJob = fixJob?.status === 'completed' ? fixJob.result : null

  if (findingQuery.isPending) {
    return (
      <div className="mx-auto max-w-5xl space-y-6">
        <Skeleton className="h-8 w-80" />
        <Skeleton className="h-64 w-full" />
      </div>
    )
  }

  if (findingQuery.isError || !findingQuery.data) {
    return (
      <div className="mx-auto max-w-4xl space-y-4">
        <Link
          to="/findings"
          className="inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground"
        >
          <ArrowLeft className="size-4" />
          Back to Findings
        </Link>
        <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
          Failed to load finding: {findingQuery.error?.message ?? 'Finding not found'}
        </div>
      </div>
    )
  }

  const finding = findingQuery.data
  const evidenceList = finding.evidence ?? []
  const activeEvidence = evidenceList[Math.min(evidenceIndex, Math.max(0, evidenceList.length - 1))]
  const baselineEvidence = evidenceList.length >= 2 ? evidenceList[0] : null
  const candidateEvidence = evidenceList.length >= 2 ? evidenceList[evidenceList.length - 1] : null

  const openInRepeater = () => {
    if (!activeEvidence) return
    const params = new URLSearchParams({
      scanId: finding.scan_id,
      findingId: finding.id,
      method: activeEvidence.request_method,
      url: activeEvidence.request_url,
    })
    if (activeEvidence.request_body) {
      params.set('body', activeEvidence.request_body)
    }
    void navigate(`/repeater?${params.toString()}`)
  }

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0 space-y-2">
          <div className="flex items-center gap-3 text-xs text-muted-foreground">
            <Link
              to={`/scans/${finding.scan_id}`}
              className="inline-flex items-center gap-1 hover:text-foreground"
            >
              <ArrowLeft className="size-3.5" />
              Back to Scan
            </Link>
          </div>

          <h1 className="text-[28px] leading-tight font-bold tracking-tight">{finding.title}</h1>

          <div className="flex flex-wrap items-center">
            <div className="flex items-center gap-2">
              <SeverityBadge severity={finding.severity} size="md" />
              <StatusBadge status={finding.status} />
            </div>
            <span className="mx-4 h-5 w-px bg-border" aria-hidden="true" />
            <div className="flex flex-wrap items-center gap-1">
              <span className="rounded border border-border bg-transparent px-2 py-0.5 text-[11px] text-muted-foreground">
                Confidence: {finding.confidence}
              </span>
              {finding.owasp_category && (
                <span className="rounded border border-border bg-transparent px-2 py-0.5 font-mono text-[11px] text-muted-foreground">
                  {finding.owasp_category}
                </span>
              )}
              {finding.cwe && (
                <span className="rounded border border-border bg-transparent px-2 py-0.5 font-mono text-[11px] text-muted-foreground">
                  {finding.cwe}
                </span>
              )}
              {(finding.compliance_notes ?? []).map((note, idx) => {
                const shortTag = note.split('—')[0].split('(')[0].trim()
                const disclaimer =
                  'Guidance only — NOT legal or compliance advice. Indicates this finding type is commonly relevant to the listed control.'
                return (
                  <span
                    key={idx}
                    title={`${note}\n\n${disclaimer}`}
                    className="rounded border border-border bg-transparent px-2 py-0.5 text-[11px] text-muted-foreground"
                  >
                    {shortTag}
                  </span>
                )
              })}
            </div>
          </div>
          {(finding.compliance_notes ?? []).length > 0 && (
            <p className="text-[11px] text-muted-foreground">
              Compliance tags are guidance only &mdash; NOT legal or compliance advice.
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Finding status"
            value={finding.status}
            disabled={statusMutation.isPending}
            onChange={(e) => statusMutation.mutate(e.target.value as FindingStatus)}
            className="h-9 rounded-lg border border-input bg-background px-3 text-sm"
          >
            {FINDING_STATUSES.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          {activeEvidence && (
            <>
              <Button
                variant="outline"
                size="sm"
                disabled={replayMutation.isPending}
                onClick={() =>
                  replayMutation.mutate({
                    scan_id: finding.scan_id,
                    method: activeEvidence.request_method,
                    url: activeEvidence.request_url,
                    headers: activeEvidence.request_headers,
                    body: activeEvidence.request_body,
                  })
                }
              >
                <Play className="size-4" />
                <span>{replayMutation.isPending ? 'Replaying...' : 'Replay'}</span>
              </Button>

              <Button variant="outline" size="sm" onClick={openInRepeater}>
                <Repeat2 className="size-4" />
                <span>Open in Repeater</span>
              </Button>
            </>
          )}

          <a href={api.findingMarkdownUrl(finding.id, true)}>
            <Button variant="outline" size="sm">
              <Download className="size-4" />
              <span>Export Markdown</span>
            </Button>
          </a>
        </div>
      </div>

      {/* Narrative Details */}
      <section className="grid divide-y divide-border rounded-[10px] border border-border bg-card p-6 shadow-card md:grid-cols-3 md:divide-x md:divide-y-0">
        <div className="space-y-1.5 pb-4 md:pr-6 md:pb-0">
          <h2 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
            Description
          </h2>
          <p className="text-sm leading-relaxed text-foreground/90">{finding.description}</p>
        </div>
        <div className="space-y-1.5 py-4 md:px-6 md:py-0">
          <h2 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
            Impact
          </h2>
          <p className="text-sm leading-relaxed text-foreground/90">
            {finding.impact ?? 'Not specified.'}
          </p>
        </div>
        <div className="space-y-1.5 pt-4 md:pt-0 md:pl-6">
          <h2 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
            Remediation
          </h2>
          <p className="text-sm leading-relaxed text-foreground/90">
            {finding.remediation ?? 'Not specified.'}
          </p>
        </div>
      </section>

      {/* Primary Detail Tabs: Evidence / AI Explanation / AI Fix Patch */}
      {(() => {
        const cachedFromFinding = finding.ai_explanation?.explanation
          ? {
              status: finding.ai_explanation.status,
              cached: true,
              provider: finding.ai_explanation.provider,
              model: finding.ai_explanation.model,
              explanation: finding.ai_explanation.explanation,
              message: finding.ai_explanation.message,
              helpful: finding.ai_explanation_helpful ?? null,
            }
          : null
        const activeAi = completedExplainFromJob ?? aiResult ?? cachedFromFinding
        const currentHelpful = aiFeedback ?? activeAi?.helpful ?? null

        const cachedFix = finding.ai_fix_patch?.diff
          ? {
              status: finding.ai_fix_patch.status,
              cached: true,
              provider: finding.ai_fix_patch.provider,
              model: finding.ai_fix_patch.model,
              diff: finding.ai_fix_patch.diff,
              framework_guess: finding.ai_fix_patch.framework_guess,
              explanation_note: finding.ai_fix_patch.explanation_note,
              fix_category: finding.ai_fix_patch.fix_category ?? null,
              patch_label: finding.ai_fix_patch.patch_label ?? null,
              verification: finding.ai_fix_patch.verification,
              message: finding.ai_fix_patch.message,
            }
          : null
        const activeFix = completedFixFromJob ?? fixResult ?? cachedFix
        const isAppLogicFix = activeFix?.fix_category === 'application_logic'
        const isVerified = activeFix?.verification?.status === 'passed' && !isAppLogicFix

        return (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-1 border-b border-border">
              <button
                type="button"
                onClick={() => setDetailTab('evidence')}
                className={cn(
                  'inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-medium transition-colors',
                  detailTab === 'evidence'
                    ? 'border-primary text-foreground'
                    : 'border-transparent text-muted-foreground hover:text-foreground',
                )}
              >
                <span>Evidence ({evidenceList.length})</span>
              </button>

              <button
                type="button"
                onClick={() => setDetailTab('explanation')}
                className={cn(
                  'inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-medium transition-colors',
                  detailTab === 'explanation'
                    ? 'border-primary text-foreground'
                    : 'border-transparent text-muted-foreground hover:text-foreground',
                )}
              >
                <span>AI Explanation</span>
                {activeAi?.cached && (
                  <span className="rounded border border-border px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                    cached
                  </span>
                )}
              </button>

              <button
                type="button"
                onClick={() => setDetailTab('fix')}
                className={cn(
                  'inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-medium transition-colors',
                  detailTab === 'fix'
                    ? 'border-primary text-foreground'
                    : 'border-transparent text-muted-foreground hover:text-foreground',
                )}
              >
                <span>AI Fix Patch</span>
                {activeFix?.verification && (
                  <span
                    className={cn(
                      'rounded border px-1.5 py-0.5 text-[10px] font-medium',
                      isVerified
                        ? 'border-status-success-border text-status-success'
                        : 'border-severity-medium-border text-severity-medium',
                    )}
                  >
                    {isVerified ? 'Verified' : 'Unverified'}
                  </span>
                )}
              </button>
            </div>

            {detailTab === 'explanation' && (
              <section className="space-y-4 rounded-[10px] border border-border bg-card p-6 shadow-card">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2">
                    <h2 className="text-base font-semibold tracking-[0.2px]">AI Explanation</h2>
                    {activeAi?.provider && (
                      <span className="rounded border border-border bg-transparent px-2 py-0.5 font-mono text-[11px] text-muted-foreground">
                        {activeAi.provider}
                        {activeAi.model ? ` · ${activeAi.model}` : ''}
                        {activeAi.cached ? ' (cached)' : ''}
                      </span>
                    )}
                  </div>

                  {!activeAi && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={isExplainRunning}
                      onClick={() => explainMutation.mutate()}
                    >
                      <span>{isExplainRunning ? 'Generating...' : 'Explain with AI'}</span>
                    </Button>
                  )}
                </div>

                {!activeAi && !isExplainRunning && !activeExplainError && (
                  <p className="text-sm text-muted-foreground">
                    Generate a structured explanation, impact summary, and remediation steps using
                    the configured AI provider.
                  </p>
                )}

                {isExplainRunning && (
                  <div className="space-y-2.5 rounded-lg border border-border bg-surface-recessed p-4">
                    <div className="flex items-center gap-2 text-xs font-medium text-foreground">
                      <span className="size-2 animate-pulse rounded-full bg-primary" />
                      <span>{explainStage}</span>
                    </div>
                    <p className="text-[11px] text-muted-foreground">
                      Running asynchronously in the background. Local CPU-only inference may take
                      30&ndash;120 seconds, especially while loading the model into memory. Results
                      are cached automatically once generated.
                    </p>
                    <Skeleton className="h-4 w-3/4" />
                    <Skeleton className="h-4 w-1/2" />
                  </div>
                )}

                {activeExplainError && !isExplainRunning && (
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-status-danger-border bg-status-danger-bg p-3 text-xs text-status-danger">
                    <span>{activeExplainError}</span>
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      onClick={() => explainMutation.mutate()}
                    >
                      <RefreshCw className="size-3" />
                      <span>Retry</span>
                    </Button>
                  </div>
                )}

                {activeAi?.status === 'skipped_low_confidence' && (
                  <div className="rounded-lg border border-status-warning-border bg-status-warning-bg/40 p-3 text-xs text-status-warning">
                    {activeAi.message}
                  </div>
                )}

                {activeAi?.explanation && (
                  <div className="space-y-4">
                    <div>
                      <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                        In one sentence
                      </h3>
                      <p className="mt-1 text-sm font-medium text-foreground">
                        {activeAi.explanation.in_one_sentence || activeAi.explanation.summary}
                      </p>
                    </div>

                    {(activeAi.explanation.why_it_matters ||
                      activeAi.explanation.attacker_motivation) && (
                      <div>
                        <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                          Why it matters
                        </h3>
                        <p className="mt-1 text-sm text-foreground/90">
                          {activeAi.explanation.why_it_matters ||
                            activeAi.explanation.attacker_motivation}
                        </p>
                      </div>
                    )}

                    {(activeAi.explanation.how_it_works || activeAi.explanation.impact) && (
                      <div>
                        <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                          How it works
                        </h3>
                        <p className="mt-1 text-sm text-foreground/90">
                          {activeAi.explanation.how_it_works || activeAi.explanation.impact}
                        </p>
                      </div>
                    )}

                    {(activeAi.explanation.fix_steps?.length ||
                      activeAi.explanation.remediation_steps?.length) && (
                      <div>
                        <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                          Fix steps
                        </h3>
                        <ol className="mt-1 list-decimal space-y-1 pl-5 text-sm text-foreground/90">
                          {(
                            activeAi.explanation.fix_steps ??
                            activeAi.explanation.remediation_steps ??
                            []
                          ).map((step, idx) => (
                            <li key={idx}>{step}</li>
                          ))}
                        </ol>
                      </div>
                    )}

                    {(activeAi.explanation.after_fixing_check ||
                      activeAi.explanation.verification_note) && (
                      <div>
                        <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                          After fixing, check
                        </h3>
                        <p className="mt-1 text-sm text-foreground/90">
                          {activeAi.explanation.after_fixing_check ||
                            activeAi.explanation.verification_note}
                        </p>
                      </div>
                    )}

                    {activeAi.explanation.code_fix && (
                      <div>
                        <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                          Code Fix
                        </h3>
                        <pre className="mt-1 overflow-x-auto rounded-lg border border-border bg-muted/40 p-3 font-mono text-xs text-foreground">
                          <code>{activeAi.explanation.code_fix}</code>
                        </pre>
                      </div>
                    )}

                    {activeAi.explanation.references.length > 0 && (
                      <div>
                        <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                          References
                        </h3>
                        <ul className="mt-1 list-disc space-y-0.5 pl-5 text-xs text-muted-foreground">
                          {activeAi.explanation.references.map((ref, idx) => (
                            <li key={idx} className="break-all">
                              {ref}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}

                    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-3 text-xs text-muted-foreground">
                      <span>
                        AI-generated explanation &mdash; verify against the raw evidence before
                        applying changes.
                      </span>
                      <div className="flex items-center gap-1.5">
                        <span>Helpful?</span>
                        <Button
                          type="button"
                          size="icon-xs"
                          variant={currentHelpful === true ? 'default' : 'outline'}
                          aria-label="Mark explanation helpful"
                          disabled={feedbackMutation.isPending}
                          onClick={() => feedbackMutation.mutate(true)}
                        >
                          <ThumbsUp className="size-3.5" />
                        </Button>
                        <Button
                          type="button"
                          size="icon-xs"
                          variant={currentHelpful === false ? 'destructive' : 'outline'}
                          aria-label="Mark explanation not helpful"
                          disabled={feedbackMutation.isPending}
                          onClick={() => feedbackMutation.mutate(false)}
                        >
                          <ThumbsDown className="size-3.5" />
                        </Button>
                      </div>
                    </div>
                  </div>
                )}
              </section>
            )}

            {detailTab === 'fix' && (
              <section className="space-y-4 rounded-[10px] border border-border bg-card p-6 shadow-card">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-base font-semibold tracking-[0.2px]">AI Fix Patch</h2>
                    {isAppLogicFix ? (
                      <span className="inline-flex items-center rounded border border-severity-medium-border bg-transparent px-2 py-0.5 text-[11px] font-medium text-severity-medium">
                        {activeFix?.patch_label ??
                          'Illustrative application logic — not a verified source patch'}
                      </span>
                    ) : (
                      activeFix?.verification && (
                        <span
                          className={cn(
                            'inline-flex items-center rounded border bg-transparent px-2 py-0.5 text-[11px] font-medium',
                            isVerified
                              ? 'border-status-success-border text-status-success'
                              : 'border-severity-medium-border text-severity-medium',
                          )}
                        >
                          {isVerified ? 'Marma-Verified' : 'Unverified — review carefully'}
                        </span>
                      )
                    )}
                    {activeFix?.framework_guess && (
                      <span className="rounded border border-border bg-transparent px-2 py-0.5 font-mono text-[11px] text-muted-foreground">
                        {activeFix.framework_guess}
                      </span>
                    )}
                    {activeFix?.model && (
                      <span className="rounded border border-border bg-transparent px-2 py-0.5 font-mono text-[11px] text-muted-foreground">
                        {activeFix.model}
                      </span>
                    )}
                  </div>

                  <div className="flex items-center gap-2">
                    {activeFix?.diff && (
                      <a href={api.findingFixPatchUrl(finding.id)} download>
                        <Button type="button" size="sm" variant="outline">
                          <Download className="size-3.5" />
                          <span>Download .patch</span>
                        </Button>
                      </a>
                    )}
                    {!activeFix && (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={isFixRunning}
                        onClick={() => fixPatchMutation.mutate()}
                      >
                        <span>{isFixRunning ? 'Generating...' : 'Generate Fix Patch'}</span>
                      </Button>
                    )}
                  </div>
                </div>

                {!activeFix && !isFixRunning && !activeFixError && (
                  <p className="text-sm text-muted-foreground">
                    Generate a minimal diff patch and verify it against an isolated in-memory mock
                    server when a fixture is available.
                  </p>
                )}

                {isFixRunning && (
                  <div className="space-y-2.5 rounded-lg border border-border bg-surface-recessed p-4">
                    <div className="flex flex-wrap items-center gap-4 text-xs">
                      <span className="inline-flex items-center gap-1.5 font-medium text-foreground">
                        <span className="size-2 animate-pulse rounded-full bg-primary" />
                        {fixStage}
                      </span>
                    </div>
                    <p className="text-[11px] text-muted-foreground">
                      Patch generation and isolated mock verification run asynchronously in the
                      background.
                    </p>
                    <Skeleton className="h-4 w-3/4" />
                    <Skeleton className="h-20 w-full" />
                  </div>
                )}

                {activeFixError && !isFixRunning && (
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-status-danger-border bg-status-danger-bg p-3 text-xs text-status-danger">
                    <span>{activeFixError}</span>
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      onClick={() => fixPatchMutation.mutate()}
                    >
                      <RefreshCw className="size-3" />
                      <span>Retry</span>
                    </Button>
                  </div>
                )}

                {activeFix?.status === 'skipped_low_confidence' && (
                  <div className="rounded-lg border border-status-warning-border bg-status-warning-bg/40 p-3 text-xs text-status-warning">
                    {activeFix.message}
                  </div>
                )}

                {activeFix?.diff && (
                  <div className="space-y-3">
                    {activeFix.explanation_note && (
                      <p className="text-sm text-foreground/90">{activeFix.explanation_note}</p>
                    )}

                    {activeFix.verification && (
                      <p className="text-xs text-muted-foreground">
                        Verification: {activeFix.verification.detail}
                      </p>
                    )}

                    {isAppLogicFix ? (
                      <div className="overflow-hidden rounded-lg border border-border bg-surface-recessed">
                        <div className="flex items-center justify-between border-b border-border bg-muted/40 px-3 py-1.5 text-[11px] font-medium tracking-wide text-muted-foreground uppercase">
                          <span>Illustrative Application-Logic Pseudocode</span>
                          <span>Not a literal diff</span>
                        </div>
                        <pre className="overflow-x-auto p-3.5 font-mono text-xs leading-relaxed text-foreground">
                          <code>{activeFix.diff}</code>
                        </pre>
                      </div>
                    ) : (
                      <pre className="overflow-x-auto rounded-lg border border-border bg-muted/40 p-3 font-mono text-xs leading-relaxed">
                        {activeFix.diff.split('\n').map((line, idx) => (
                          <div
                            key={idx}
                            className={cn(
                              line.startsWith('+') && !line.startsWith('+++')
                                ? 'text-status-success'
                                : line.startsWith('-') && !line.startsWith('---')
                                  ? 'text-status-danger'
                                  : line.startsWith('@@')
                                    ? 'text-primary'
                                    : 'text-foreground/90',
                            )}
                          >
                            {line || ' '}
                          </div>
                        ))}
                      </pre>
                    )}

                    <div className="rounded-lg border border-status-warning-border bg-status-warning-bg/30 p-3 text-xs text-muted-foreground">
                      <strong className="text-foreground">Important:</strong>{' '}
                      {isAppLogicFix ? (
                        <>
                          This is illustrative application logic, not a verified source-code patch
                          &mdash; your codebase&rsquo;s actual implementation will differ.{' '}
                          <strong>Never</strong> rely on reverse-proxy or gateway configuration to
                          fix authorization or business-logic flaws.
                        </>
                      ) : (
                        <>
                          This patch is AI-generated and is <strong>never</strong> applied
                          automatically by Marma. &ldquo;Marma-Verified&rdquo; means the fix pattern
                          was confirmed against an isolated in-memory mock reproduction of the
                          vulnerability &mdash; <strong>not</strong> the real target&rsquo;s actual
                          source code. A human must review and test it before applying to real code.
                        </>
                      )}
                    </div>
                  </div>
                )}
              </section>
            )}

            {detailTab === 'evidence' && (
              <section className="space-y-4 rounded-[10px] border border-border bg-card p-6 shadow-card">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1">
                    {(
                      [
                        'request',
                        'response',
                        ...(baselineEvidence && candidateEvidence ? ['diff'] : []),
                      ] as EvidenceTab[]
                    ).map((t) => (
                      <button
                        key={t}
                        type="button"
                        onClick={() => setEvidenceTab(t)}
                        className={cn(
                          'rounded-md px-3 py-1.5 text-xs font-medium capitalize transition-colors',
                          evidenceTab === t
                            ? 'bg-surface-elevated text-foreground shadow-sm'
                            : 'text-muted-foreground hover:text-foreground',
                        )}
                      >
                        {t}
                      </button>
                    ))}
                  </div>

                  {evidenceList.length > 1 && (
                    <div className="flex flex-wrap gap-1.5">
                      {evidenceList.map((ev, idx) => (
                        <button
                          key={ev.id}
                          type="button"
                          onClick={() => setEvidenceIndex(idx)}
                          className={cn(
                            'rounded-md border px-2.5 py-1 text-xs font-medium',
                            idx === evidenceIndex
                              ? 'border-status-active bg-status-active-bg text-status-active'
                              : 'border-border bg-background text-muted-foreground hover:text-foreground',
                          )}
                        >
                          #{idx + 1} {ev.request_method} {ev.response_status ?? ''}
                        </button>
                      ))}
                    </div>
                  )}
                </div>

                {!activeEvidence ? (
                  <p className="text-sm text-muted-foreground">
                    No evidence attached to this finding.
                  </p>
                ) : evidenceTab === 'diff' && baselineEvidence && candidateEvidence ? (
                  <DiffViewer
                    baselineLabel={baselineEvidence.note ?? 'Baseline response (#1)'}
                    candidateLabel={
                      candidateEvidence.note ?? `Finding response (#${evidenceList.length})`
                    }
                    baselineText={baselineEvidence.response_body}
                    candidateText={candidateEvidence.response_body}
                  />
                ) : (
                  <HttpViewer
                    key={`${activeEvidence.id}-${evidenceTab}`}
                    data={activeEvidence}
                    defaultTab={evidenceTab === 'response' ? 'response' : 'request'}
                    hideTabs
                  />
                )}
              </section>
            )}
          </div>
        )
      })()}

      {/* Replay Result */}
      {replayResponse && (
        <section className="space-y-3 rounded-xl border border-status-active-border bg-card p-5">
          <h2 className="text-base font-semibold tracking-tight">Latest Replay Response</h2>
          <HttpViewer
            data={{
              request_method: replayResponse.request_method,
              request_url: replayResponse.request_url,
              request_headers: replayResponse.request_headers,
              request_body: replayResponse.request_body,
              response_status: replayResponse.response_status,
              response_headers: replayResponse.response_headers,
              response_body: replayResponse.response_body,
              response_time_ms: replayResponse.response_time_ms,
              note: 'Replayed via backend scope-locked repeater',
            }}
            defaultTab="response"
          />
        </section>
      )}
    </div>
  )
}
