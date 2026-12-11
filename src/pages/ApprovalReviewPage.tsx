import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Clock,
  GitBranch,
  Layers,
  Lock,
  LogOut,
  RefreshCw,
  ShieldCheck,
  X,
  XCircle,
} from 'lucide-react';
import { SifyLogo } from '../components/SifyLogo';
import { StatusBadge } from '../components/StatusBadge';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../services/apiClient';

interface AuthorizedApproverView {
  username: string;
  full_name?: string | null;
  jenkins_username?: string | null;
}

interface ApprovalDecisionEntry {
  user_id?: string;
  username: string;
  full_name?: string | null;
  decision: 'approved' | 'rejected' | string;
  comment?: string;
  decided_at: string;
}

interface ApprovalReviewData {
  id: string;
  pipeline_id: string;
  pipeline_name: string;
  pipeline_type: string;
  branch: string;
  build_number: number;
  stage_name: string;
  approval_name: string;
  status: string;
  approval_policy: string;
  min_approvals: number;
  required_approvals: number;
  approved_count: number;
  authorized_approvers: AuthorizedApproverView[];
  approvals: ApprovalDecisionEntry[];
  decided_by?: string | null;
  decided_at?: string | null;
  expires_at: string;
  is_expired: boolean;
  already_decided: boolean;
  can_approve: boolean;
  can_reject: boolean;
  denial_reason?: string | null;
  approval_token?: string | null;
}

function formatTs(raw?: string | null): string {
  if (!raw) return '—';
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toLocaleString();
}

function mapStatusToBadge(
  status: string
): 'Success' | 'Failed' | 'Aborted' | 'WaitingApproval' | 'Pending' {
  if (status === 'Approved') return 'Success';
  if (status === 'Rejected' || status === 'TimedOut' || status === 'Expired') return 'Failed';
  if (status === 'Aborted') return 'Aborted';
  if (status === 'WaitingApproval') return 'WaitingApproval';
  return 'Pending';
}

export const ApprovalReviewPage: React.FC = () => {
  const { loading: authLoading, isAuthenticated, user, login, logout } = useAuth();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loginSubmitting, setLoginSubmitting] = useState(false);
  const [loginError, setLoginError] = useState('');

  const [review, setReview] = useState<ApprovalReviewData | null>(null);
  const [loadingReview, setLoadingReview] = useState(false);
  const [reviewError, setReviewError] = useState('');
  const [comment, setComment] = useState('');
  const [confirmAction, setConfirmAction] = useState<'approve' | 'reject' | null>(null);
  const [submittingDecision, setSubmittingDecision] = useState(false);
  const [actionSuccessMsg, setActionSuccessMsg] = useState('');
  const [actionErrorMsg, setActionErrorMsg] = useState('');

  const loadReviewContext = useCallback(async () => {
    if (!isAuthenticated) return;
    setLoadingReview(true);
    setReviewError('');
    try {
      const qs = typeof window !== 'undefined' ? window.location.search : '';
      const data = await apiRequest<ApprovalReviewData>(`/api/approvals/review${qs}`);
      setReview(data);
    } catch (err: any) {
      setReview(null);
      setReviewError(err?.detail || err?.message || 'Unable to load pipeline approval details.');
    } finally {
      setLoadingReview(false);
    }
  }, [isAuthenticated]);

  useEffect(() => {
    if (!authLoading && isAuthenticated) {
      void loadReviewContext();
    }
  }, [authLoading, isAuthenticated, loadReviewContext]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoginError('');
    setLoginSubmitting(true);
    try {
      await login(username.trim(), password);
      setPassword('');
    } catch (err: any) {
      setLoginError(
        err?.detail || err?.message || 'Sign-in failed. Please verify your username and password.'
      );
    } finally {
      setLoginSubmitting(false);
    }
  };

  const handleDecisionSubmit = async () => {
    if (!review || !confirmAction || !review.approval_token) return;
    setSubmittingDecision(true);
    setActionErrorMsg('');
    setActionSuccessMsg('');
    try {
      const res = await apiRequest<{ approval?: ApprovalReviewData } | ApprovalReviewData>(
        '/api/approvals/review/decision',
        {
          method: 'POST',
          body: JSON.stringify({
            approval_token: review.approval_token,
            decision: confirmAction,
            comment: comment.trim(),
          }),
        }
      );
      const updatedReview: ApprovalReviewData =
        res && typeof res === 'object' && 'approval' in res && res.approval
          ? res.approval
          : (res as ApprovalReviewData);
      setReview(updatedReview);
      setConfirmAction(null);
      setComment('');
      if (confirmAction === 'approve') {
        setActionSuccessMsg(
          updatedReview.status === 'Approved'
            ? 'Approval recorded and confirmed with Jenkins. Pipeline execution is resuming.'
            : `Your approval vote has been recorded (${updatedReview.approved_count}/${updatedReview.required_approvals} required).`
        );
      } else {
        setActionSuccessMsg('Rejection recorded and submitted to Jenkins. Pipeline stage aborted.');
      }
    } catch (err: any) {
      setConfirmAction(null);
      setActionErrorMsg(
        err?.detail || err?.message || 'Unable to submit approval decision. Please refresh and retry.'
      );
      void loadReviewContext();
    } finally {
      setSubmittingDecision(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#F4F7FA] text-[#0F2433] flex flex-col">
      {/* Header */}
      <header className="bg-white border-b border-[#DCE4EC] px-6 py-3.5">
        <div className="max-w-4xl mx-auto flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <SifyLogo variant="light-bg" />
            <span className="h-5 w-px bg-[#DCE4EC]" />
            <div className="flex items-center gap-1.5 text-xs font-semibold text-[#0C3346]">
              <ShieldCheck className="w-4 h-4 text-[#64A70B]" />
              <span>Pipeline Approval Review</span>
            </div>
          </div>

          {isAuthenticated && user && (
            <div className="flex items-center gap-3 text-xs">
              <span className="text-[#475569]">
                Signed in as{' '}
                <strong className="text-[#0C3346]">{user.full_name || user.username}</strong>
              </span>
              <button
                type="button"
                onClick={() => {
                  setReview(null);
                  setConfirmAction(null);
                  setActionSuccessMsg('');
                  setActionErrorMsg('');
                  void logout();
                }}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#CBD5E1] bg-[#F8FAFC] hover:bg-[#EDF2F7] text-[#0C3346] font-medium cursor-pointer"
              >
                <LogOut className="w-3 h-3" />
                <span>Sign Out</span>
              </button>
            </div>
          )}
        </div>
      </header>

      {/* Body */}
      <main className="flex-1 px-4 py-8">
        <div className="max-w-3xl mx-auto">
          {authLoading ? (
            <div className="bg-white rounded-xl border border-[#DCE4EC] p-10 flex flex-col items-center justify-center gap-3 shadow-sm">
              <div className="w-7 h-7 rounded-full border-2 border-[#0C3346] border-t-[#64A70B] animate-spin" />
              <p className="text-xs text-[#64748B]">Verifying session...</p>
            </div>
          ) : !isAuthenticated ? (
            <div className="max-w-md mx-auto">
              <form
                onSubmit={handleLogin}
                className="rounded-xl border border-[#DCE4EC] bg-white p-7 space-y-5 shadow-sm"
              >
                <div className="space-y-1.5">
                  <div className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#64A70B]">
                    <ShieldCheck className="w-4 h-4" />
                    <span>Authorized Approver Verification</span>
                  </div>
                  <h1 className="text-lg font-bold text-[#0C3346]">
                    Sign in to Review Pipeline Approval
                  </h1>
                  <p className="text-xs text-[#64748B]">
                    Authenticate with your platform credentials to inspect this build stage and
                    approve or reject deployment.
                  </p>
                </div>

                {loginError && (
                  <div className="px-3.5 py-2.5 rounded-md bg-rose-50 border border-rose-200 text-xs text-rose-700">
                    {loginError}
                  </div>
                )}

                <div>
                  <label className="block text-xs font-medium text-[#334155] mb-1.5">
                    Username or Email
                  </label>
                  <input
                    type="text"
                    required
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="Enter your username or email"
                    className="w-full px-3.5 py-2.5 rounded-md bg-white border border-[#CBD5E1] focus:border-[#0C3346] focus:ring-2 focus:ring-[#0C3346]/15 focus:outline-none text-xs text-[#0F2433]"
                  />
                </div>

                <div>
                  <label className="block text-xs font-medium text-[#334155] mb-1.5">
                    Password
                  </label>
                  <input
                    type="password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter your password"
                    className="w-full px-3.5 py-2.5 rounded-md bg-white border border-[#CBD5E1] focus:border-[#0C3346] focus:ring-2 focus:ring-[#0C3346]/15 focus:outline-none text-xs text-[#0F2433]"
                  />
                </div>

                <button
                  type="submit"
                  disabled={loginSubmitting}
                  className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-md bg-[#0C3346] hover:bg-[#134760] disabled:opacity-60 text-xs font-semibold text-white transition-colors cursor-pointer"
                >
                  <Lock className="w-3.5 h-3.5" />
                  <span>{loginSubmitting ? 'Verifying...' : 'Sign In & Review Approval'}</span>
                </button>
              </form>
            </div>
          ) : loadingReview && !review ? (
            <div className="bg-white rounded-xl border border-[#DCE4EC] p-10 flex flex-col items-center justify-center gap-3 shadow-sm">
              <div className="w-7 h-7 rounded-full border-2 border-[#0C3346] border-t-[#64A70B] animate-spin" />
              <p className="text-xs text-[#64748B]">
                Synchronizing approval gate status with Jenkins...
              </p>
            </div>
          ) : reviewError ? (
            <div className="bg-white rounded-xl border border-rose-200 p-6 space-y-4 shadow-sm">
              <div className="flex items-start gap-3">
                <XCircle className="w-5 h-5 text-rose-600 shrink-0 mt-0.5" />
                <div className="space-y-1">
                  <h2 className="text-sm font-semibold text-[#0C3346]">
                    Unable to Load Approval Request
                  </h2>
                  <p className="text-xs text-rose-700">{reviewError}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => void loadReviewContext()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#CBD5E1] bg-[#F8FAFC] hover:bg-[#EDF2F7] text-xs font-medium text-[#0C3346] cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Retry</span>
              </button>
            </div>
          ) : review ? (
            <div className="space-y-4">
              {actionSuccessMsg && (
                <div className="rounded-lg border border-emerald-200 bg-emerald-50 p-4 flex items-start gap-3">
                  <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" />
                  <p className="text-xs font-medium text-emerald-900">{actionSuccessMsg}</p>
                </div>
              )}

              {actionErrorMsg && (
                <div className="rounded-lg border border-rose-200 bg-rose-50 p-4 flex items-start gap-3">
                  <XCircle className="w-5 h-5 text-rose-600 shrink-0 mt-0.5" />
                  <p className="text-xs font-medium text-rose-800">{actionErrorMsg}</p>
                </div>
              )}

              <div className="bg-white rounded-xl border border-[#DCE4EC] p-6 space-y-5 shadow-sm">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#EDF2F7] pb-4">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <h1 className="text-lg font-bold text-[#0C3346]">{review.pipeline_name}</h1>
                      <StatusBadge status={mapStatusToBadge(review.status)} />
                      <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-[#F1F5F9] text-[#475569]">
                        {review.status}
                      </span>
                    </div>
                    <p className="text-xs text-[#64748B]">
                      {review.pipeline_type} Pipeline • Policy:{' '}
                      <strong className="text-[#0C3346]">{review.approval_policy}</strong> (
                      {review.approved_count}/{review.required_approvals} approved)
                    </p>
                  </div>

                  <button
                    type="button"
                    disabled={loadingReview}
                    onClick={() => void loadReviewContext()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#CBD5E1] bg-[#F8FAFC] hover:bg-[#EDF2F7] text-xs font-medium text-[#0C3346] cursor-pointer disabled:opacity-50"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${loadingReview ? 'animate-spin' : ''}`} />
                    <span>Refresh Status</span>
                  </button>
                </div>

                {/* Required Build & Gate Metadata Grid */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
                    <div className="text-[11px] uppercase tracking-wider text-[#64748B] font-semibold">
                      Pipeline Name
                    </div>
                    <div className="mt-1 text-sm font-semibold text-[#0C3346]">
                      {review.pipeline_name}
                    </div>
                  </div>

                  <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
                    <div className="text-[11px] uppercase tracking-wider text-[#64748B] font-semibold">
                      Branch Name
                    </div>
                    <div className="mt-1 flex items-center gap-1.5 text-sm font-mono font-semibold text-[#0C3346]">
                      <GitBranch className="w-3.5 h-3.5 text-[#0C3346]" />
                      <span>{review.branch}</span>
                    </div>
                  </div>

                  <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
                    <div className="text-[11px] uppercase tracking-wider text-[#64748B] font-semibold">
                      Build Number
                    </div>
                    <div className="mt-1 text-sm font-mono font-semibold text-[#0C3346]">
                      #{review.build_number}
                    </div>
                  </div>

                  <div className="rounded-lg border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
                    <div className="text-[11px] uppercase tracking-wider text-[#64748B] font-semibold">
                      Approval Stage Name
                    </div>
                    <div className="mt-1 flex items-center gap-1.5 text-sm font-semibold text-[#0C3346]">
                      <Layers className="w-3.5 h-3.5 text-[#0C3346]" />
                      <span>{review.stage_name}</span>
                    </div>
                  </div>
                </div>

                {/* Link Expiry & Authorized Approvers */}
                <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-[#475569] bg-[#F8FAFC] rounded-lg border border-[#E2E8F0] px-4 py-3">
                  <div className="flex items-center gap-1.5">
                    <Clock className="w-3.5 h-3.5 text-[#0C3346]" />
                    <span>
                      Link expires: <strong className="text-[#0C3346]">{formatTs(review.expires_at)}</strong>
                    </span>
                  </div>
                  {review.authorized_approvers.length > 0 && (
                    <div>
                      Authorized Approvers:{' '}
                      <span className="font-mono text-[#0C3346]">
                        {review.authorized_approvers
                          .map((a) => a.full_name || a.username || a.jenkins_username)
                          .join(', ')}
                      </span>
                    </div>
                  )}
                </div>

                {/* Recorded Decisions History */}
                {review.approvals.length > 0 && (
                  <div className="space-y-2">
                    <div className="text-xs font-semibold text-[#0C3346]">Decision History</div>
                    <div className="rounded-lg border border-[#DCE4EC] bg-[#F4F7FA] divide-y divide-[#DCE4EC]">
                      {review.approvals.map((entry, idx) => (
                        <div
                          key={`${entry.username}-${idx}`}
                          className="px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`font-semibold uppercase text-[10px] px-1.5 py-0.5 rounded ${
                                entry.decision === 'approved'
                                  ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                                  : 'bg-rose-50 text-rose-700 border border-rose-200'
                              }`}
                            >
                              {entry.decision}
                            </span>
                            <span className="font-medium text-[#0C3346]">
                              {entry.full_name || entry.username}
                            </span>
                            {entry.comment && (
                              <span className="text-[#475569]">— "{entry.comment}"</span>
                            )}
                          </div>
                          <span className="text-[11px] font-mono text-[#64748B]">
                            {formatTs(entry.decided_at)}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Decision Form or Status Notice */}
                {review.can_approve && review.can_reject ? (
                  <div className="pt-4 border-t border-[#EDF2F7] space-y-4">
                    <div>
                      <label
                        htmlFor="approval-comment"
                        className="block text-xs font-semibold text-[#0C3346] mb-1.5"
                      >
                        Approval Comments (Optional)
                      </label>
                      <textarea
                        id="approval-comment"
                        rows={3}
                        value={comment}
                        onChange={(e) => setComment(e.target.value)}
                        placeholder="Add optional release notes or review rationale..."
                        className="w-full px-3.5 py-2.5 rounded-md bg-white border border-[#CBD5E1] focus:border-[#0C3346] focus:ring-2 focus:ring-[#0C3346]/15 focus:outline-none text-xs text-[#0F2433]"
                      />
                    </div>

                    {confirmAction ? (
                      <div className="rounded-lg border border-amber-200 bg-amber-50 p-4 flex flex-wrap items-center justify-between gap-3">
                        <div className="flex items-start gap-2.5">
                          <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
                          <div className="text-xs text-[#0F2433]">
                            Confirm <strong>{confirmAction === 'approve' ? 'Approval' : 'Rejection'}</strong>{' '}
                            for stage <strong>{review.stage_name}</strong> on build{' '}
                            <strong>#{review.build_number}</strong>? This action updates Jenkins immediately.
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            disabled={submittingDecision}
                            onClick={() => setConfirmAction(null)}
                            className="px-3 py-1.5 rounded-md border border-[#CBD5E1] bg-white hover:bg-[#F8FAFC] text-xs font-medium text-[#0F2433] cursor-pointer disabled:opacity-50"
                          >
                            Cancel
                          </button>
                          <button
                            type="button"
                            disabled={submittingDecision}
                            onClick={() => void handleDecisionSubmit()}
                            className={`inline-flex items-center gap-1.5 px-4 py-1.5 rounded-md text-xs font-semibold text-white cursor-pointer disabled:opacity-60 ${
                              confirmAction === 'approve'
                                ? 'bg-emerald-600 hover:bg-emerald-500'
                                : 'bg-rose-600 hover:bg-rose-500'
                            }`}
                          >
                            {confirmAction === 'approve' ? (
                              <Check className="w-3.5 h-3.5" />
                            ) : (
                              <X className="w-3.5 h-3.5" />
                            )}
                            <span>
                              {submittingDecision
                                ? 'Submitting...'
                                : confirmAction === 'approve'
                                ? 'Confirm Approve'
                                : 'Confirm Reject'}
                            </span>
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="flex flex-wrap items-center justify-end gap-3">
                        <button
                          type="button"
                          onClick={() => setConfirmAction('reject')}
                          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md border border-rose-200 bg-rose-50 hover:bg-rose-100 text-xs font-semibold text-rose-700 cursor-pointer"
                        >
                          <X className="w-4 h-4" />
                          <span>Reject</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmAction('approve')}
                          className="inline-flex items-center gap-1.5 px-5 py-2 rounded-md bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white cursor-pointer"
                        >
                          <Check className="w-4 h-4" />
                          <span>Approve</span>
                        </button>
                      </div>
                    )}
                  </div>
                ) : (
                  review.denial_reason && (
                    <div
                      className={`rounded-lg border p-4 flex items-start gap-2.5 text-xs ${
                        review.status === 'Approved'
                          ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                          : 'border-amber-200 bg-amber-50 text-amber-900'
                      }`}
                    >
                      {review.status === 'Approved' ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
                      ) : (
                        <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
                      )}
                      <span>{review.denial_reason}</span>
                    </div>
                  )
                )}
              </div>
            </div>
          ) : null}
        </div>
      </main>
    </div>
  );
};

