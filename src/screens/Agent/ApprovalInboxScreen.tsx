import { ActionTouchable } from '../../components/ScreenActions';
import { errorDisplayCopy } from '../../i18n/displayCopy';
import { withBiometricAction, assertBiometricAction } from '../../core/security/biometricAction';
/**
 * ApprovalInboxScreen — Trust Layer (app half), the HUMAN APPROVAL INBOX.
 *
 * An agent asks THIS human, through the SDK/MCP, to approve a described action.
 * The request lands here (GET /v1/wallet/approval-requests) showing the agent and
 * the plain-language action description. The human taps Approve / Reject; a
 * biometric gate opens; a `human_approval` PE is sealed on the human's OWN chain
 * (at its existing attestation tier) via the EXISTING mobile PE path
 * (ProvenanceEnvelopeManager → RelayAPIService.submitPE, which auto-attaches App
 * Attest); the request is then resolved (POST.../resolve) with the sealed
 * approval PE id + decision. The agent's next PE cites the approval as a `pe:`
 * origin and the vocabulary counts it.
 *
 * GATE-WRITTEN requests: a site (the gate) wrote and signed the action itself. The phone
 * re-verifies the gate's signature under the key the site publishes, recomputes the action hash
 * and requires it to equal the relay's, and only then shows the GATE's text and fields under the
 * verified domain — never agent-written text. A request that does not verify shows a refusal and
 * offers only Reject. An answer is an EIP-191 signature by this person's wallet over the gate
 * approval message, plus the sealed `human_approval` PE (subject_hash = the action hash).
 *
 * this is NOT an agent gate. Nothing here authorizes, budgets, or blocks
 * an agent action — the agent already acted or will act regardless; the human's
 * approval is a signed record that prices accountability, not a permission.
 *
 * Metadata only: the approval PE carries the agent wallet id, a decision code, the
 * subject PE id, and the action-description CONTENT HASH — never the description
 * text itself (privacy).
 */
import React, { useCallback, useEffect, useState } from 'react';
import {
    View,
    Text,
    StyleSheet,
    ScrollView,
    RefreshControl,
    ActivityIndicator,
    Alert,
    Platform,
} from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { useNavigation, useFocusEffect } from '@react-navigation/native';
import { Ionicons } from '@expo/vector-icons';
import { useTranslation } from 'react-i18next';
import { COLORS, SPACING, BORDER_RADIUS } from '../../constants/theme';
import RelayAPIService from '../../services/RelayAPIService';
import type { HumanApprovalRequest } from '../../services/RelayAPIService';
import ProvenanceEnvelopeManager from '../../core/provenance/ProvenanceEnvelopeManager';
import BackButton, { BACK_BUTTON_SIZE } from '../../components/BackButton';
import { agentNameFor, loadAgentNameMap, type AgentNameMap } from '../../core/agents/agentNames';
import { requestAttentionRefresh } from '../../core/attention/attentionRefresh';
import SeedManager from '../../core/wallet/SeedManager';
import { ActionWallet } from '../../core/security/ActionWallet';
import { fetchRequesterKeysHttps, requesterKeyFetcher } from '../../core/presentation/challengeEnvelope';
import { buildGateApprovalAnswer, gateCheckCouldNotReach, verifyApprovalDescriptionDigest, verifyGateActionOnDevice, type GateActionCheck } from '../../core/approvals/gateAction';

/** How long the inbox waits for a gate's published key before calling the gate unreachable. */
const INBOX_KEY_FETCH_TIMEOUT_MS = 15_000;

function formatExpiry(expiresAtMs: number, t: (k: string, o?: Record<string, unknown>) => string): string {
    if (!expiresAtMs) return '';
    const diff = expiresAtMs - Date.now();
    if (diff <= 0) return t('trustLayer.approvalInbox.expired');
    return t('trustLayer.approvalInbox.expires', { time: new Date(expiresAtMs).toLocaleString() });
}

function fieldValue(v: string | number | boolean): string {
    return typeof v === 'string' ? v : String(v);
}

export default function ApprovalInboxScreen(): React.ReactElement {
    const { t } = useTranslation();
    const navigation = useNavigation();

    const [requests, setRequests] = useState<HumanApprovalRequest[]>([]);
    const [loading, setLoading] = useState(true);
    const [refreshing, setRefreshing] = useState(false);
    const [busyId, setBusyId] = useState<string | null>(null);
    // The phone's own verdict on each gate-written request (absent = still checking).
    const [checks, setChecks] = useState<Map<string, GateActionCheck>>(new Map());
    // Bumped by "Try again" on a request whose gate key could not be fetched.
    const [recheck, setRecheck] = useState(0);
    // Item 4: show the agent's NAME (the human's name for it), never the raw wallet id.
    const [names, setNames] = useState<AgentNameMap>(new Map());
    const agentLabel = useCallback(
        (walletId: string) => agentNameFor(walletId, names) ?? t('attention.unknownAgent'),
        [names, t],
    );

    const load = useCallback(async () => {
        const [list, nameMap] = await Promise.all([
            RelayAPIService.getWalletApprovalRequests(),
            loadAgentNameMap(),
        ]);
        setRequests(list);
        setNames(nameMap);
    }, []);

    // Re-verify every gate-written request on this phone: the gate's signature under its published
    // key and the action hash against the relay's. Nothing from such a request shows until it passes.
    useEffect(() => {
        let cancelled = false;
        // A gate that has scaled to zero can take several seconds to answer its first request, so the
        // inbox allows longer than the presentation screen before it calls the gate unreachable.
        const fetchKeys = requesterKeyFetcher(
            Platform.OS,
            (domain) => RelayAPIService.fetchPresentationRequesterKeys(domain),
            (domain) => fetchRequesterKeysHttps(domain, { timeoutMs: INBOX_KEY_FETCH_TIMEOUT_MS }),
        );
        const gateRequests = requests.filter((r) => r.kind === 'gate_action');
        void Promise.all(gateRequests.map(async (r) => {
            const check = await verifyGateActionOnDevice({
                gateAction: r.gate_action ?? null,
                relayActionSha256: r.action_sha256 ?? '',
                relayGateDomain: r.gate_domain ?? null,
                agentWalletId: r.agent_wallet_id,
                fetchRequesterKeys: fetchKeys,
            });
            return [r.request_id, check] as const;
        })).then((pairs) => {
            if (!cancelled) setChecks(new Map(pairs));
        });
        return () => { cancelled = true; };
    }, [requests, recheck]);

    const retryCheck = useCallback((requestId: string) => {
        setChecks((prev) => {
            const next = new Map(prev);
            next.delete(requestId);
            return next;
        });
        setRecheck((n) => n + 1);
    }, []);

    useFocusEffect(
        useCallback(() => {
            (async () => { await load(); setLoading(false); })();
        }, [load]),
    );

    const onRefresh = useCallback(async () => {
        setRefreshing(true);
        await load();
        setRefreshing(false);
    }, [load]);

    const done = useCallback((req: HumanApprovalRequest, decision: 'approved' | 'rejected', envelopeId: string) => {
        // Optimistically drop it from the list, then re-read; the bell clears with it.
        setRequests((prev) => prev.filter((r) => r.request_id !== req.request_id));
        requestAttentionRefresh();
        Alert.alert(
            decision === 'approved'
                ? t('trustLayer.approvalInbox.approved')
                : t('trustLayer.approvalInbox.rejected'),
            t('trustLayer.approvalInbox.sealedAs', { id: `${envelopeId.slice(0, 18)}…` }),
        );
        void load();
    }, [load, t]);

    const decide = useCallback(async (req: HumanApprovalRequest, decision: 'approved' | 'rejected') => {
        if (busyId) return;
        setBusyId(req.request_id);
        try {
            return await withBiometricAction(decision === 'approved'
                ? t('trustLayer.approvalInbox.biometricApprove')
                : t('trustLayer.approvalInbox.biometricReject'), async (biometricAction) => {

                    assertBiometricAction(biometricAction);
                    if (req.kind === 'gate_action') {
                        // Approving needs this phone's own verification; an unverified request can
                        // only be rejected (buildGateApprovalAnswer refuses anything else).
                        const answer = buildGateApprovalAnswer({
                            requestId: req.request_id,
                            agentWalletId: req.agent_wallet_id,
                            check: checks.get(req.request_id) ?? null,
                            relayActionSha256: req.action_sha256 ?? '',
                            relayGateDomain: req.gate_domain ?? null,
                            decision,
                        });
                        const pk = await SeedManager.getEVMPrivateKey(biometricAction);
                        const signature = await new ActionWallet(pk, biometricAction).signMessage(answer.message);
                        const envelope = await ProvenanceEnvelopeManager.createEnvelope({
                            actionType: 'human_approval',
                            intentText: '',
                            assetSymbol: '',
                            amount: '0',
                            chainId: 'provian',
                            riskScore: 0,
                            riskCategory: 'low',
                            policyDecision: 'allow',
                            agentId: req.agent_wallet_id,
                            approvalMetadata: answer.metadata,
                        }, biometricAction);
                        const resolved = await RelayAPIService.resolveGateApprovalRequest(req.request_id, {
                            decision, signature, approval_pe_id: envelope.envelope_id,
                        }, biometricAction);
                        if (!resolved.ok) throw new Error(resolved.error ?? t('trustLayer.approvalInbox.failed'));
                        done(req, decision, envelope.envelope_id);
                        return;
                    }
                    if (req.kind !== 'gate_action' && !verifyApprovalDescriptionDigest(req.action_description, req.action_description_sha256)) {
                        throw new Error(t('trustLayer.approvalInbox.gateUnverified'));
                    }
                    // Seal the human_approval PE on this human's chain (metadata only).
                    // subject_hash anchors on the request's action-description content hash;
                    // the description text never rides the record.
                    const envelope = await ProvenanceEnvelopeManager.createEnvelope({
                        actionType: 'human_approval',
                        intentText: '',
                        assetSymbol: '',
                        amount: '0',
                        chainId: 'provian',
                        riskScore: 0,
                        riskCategory: 'low',
                        policyDecision: 'allow',
                        agentId: req.agent_wallet_id,
                        approvalMetadata: {
                            agent_wallet_id: req.agent_wallet_id,
                            decision,
                            subject_pe_id: req.subject_pe_id,
                            subject_hash: req.action_description_sha256,
                            // the request id is the mint-once anchor — the relay keys the
                            // human_approval mint on it so one request mints once, however many
                            // approval PEs are sealed against it.
                            request_id: req.request_id,
                        },
                    }, biometricAction);
                    // Mark the request resolved with the sealed approval PE id. Best-effort:
                    // the approval PE is already the substantive artifact; a resolve failure
                    // just leaves the item to lapse by its own expiry.
                    await RelayAPIService.resolveApprovalRequest(req.request_id, {
                        approval_pe_id: envelope.envelope_id,
                        decision,
                    }, biometricAction);
                    done(req, decision, envelope.envelope_id);

                }, undefined);
        } catch (e) {
            Alert.alert(t('trustLayer.approvalInbox.failed'), errorDisplayCopy(e instanceof Error ? e.message : t('common.error')));
        } finally {
            setBusyId(null);
        }
    }, [busyId, checks, done, t]);

    const confirm = useCallback((req: HumanApprovalRequest, decision: 'approved' | 'rejected') => {
        const check = req.kind === 'gate_action' ? checks.get(req.request_id) : undefined;
        if (decision === 'approved' && req.kind !== 'gate_action' && !verifyApprovalDescriptionDigest(req.action_description, req.action_description_sha256)) {
            Alert.alert(t('trustLayer.approvalInbox.gateUnverified'), t('trustLayer.approvalInbox.gateUnverified'));
            return;
        }
        Alert.alert(
            t('trustLayer.approvalInbox.reviewTitle'),
            check?.ok === true
                ? t('trustLayer.approvalInbox.gateReviewBody', { domain: check.envelope.gate })
                : t('trustLayer.approvalInbox.reviewBody', { agent: agentLabel(req.agent_wallet_id) }),
            [
                { text: t('common.cancel'), style: 'cancel' },
                {
                    text: decision === 'approved' ? t('common.approve') : t('common.reject'),
                    style: decision === 'approved' ? 'default' : 'destructive',
                    onPress: () => void decide(req, decision),
                },
            ],
        );
    }, [agentLabel, checks, decide, t]);

    const renderGateBody = (req: HumanApprovalRequest): { body: React.ReactElement; canApprove: boolean; checking: boolean } => {
        const check = checks.get(req.request_id);
        if (check === undefined) {
            return {
                checking: true,
                canApprove: false,
                body: (
                    <View style={styles.checkingRow}>
                        <ActivityIndicator size="small" color={COLORS.platinum} />
                        <Text style={styles.checkingText}>{t('trustLayer.approvalInbox.gateVerifying')}</Text>
                    </View>
                ),
            };
        }
        if (gateCheckCouldNotReach(check)) {
            const domain = req.gate_domain || t('trustLayer.approvalInbox.gateUnknownDomain');
            return {
                checking: false,
                canApprove: false,
                body: (
                    <View style={styles.unreachableBox}>
                        <View style={styles.signedRow}>
                            <Ionicons name="cloud-offline-outline" size={16} color={COLORS.warning} />
                            <Text style={styles.unreachableTitle}>{t('trustLayer.approvalInbox.gateUnreachable', { domain })}</Text>
                        </View>
                        <Text style={styles.refusalBody}>{t('trustLayer.approvalInbox.gateUnreachableBody', { domain })}</Text>
                        <ActionTouchable style={styles.retryBtn} onPress={() => retryCheck(req.request_id)}>
                            <Ionicons name="refresh" size={16} color={COLORS.platinum} />
                            <Text style={styles.retryBtnText}>{t('trustLayer.approvalInbox.gateRetry')}</Text>
                        </ActionTouchable>
                    </View>
                ),
            };
        }
        if (check.ok !== true) {
            return {
                checking: false,
                canApprove: false,
                body: (
                    <View style={styles.refusalBox}>
                        <View style={styles.signedRow}>
                            <Ionicons name="warning" size={16} color={COLORS.error} />
                            <Text style={styles.refusalTitle}>{t('trustLayer.approvalInbox.gateUnverified')}</Text>
                        </View>
                        <Text style={styles.refusalBody}>
                            {t('trustLayer.approvalInbox.gateUnverifiedBody', { domain: req.gate_domain || t('trustLayer.approvalInbox.gateUnknownDomain') })}
                        </Text>
                    </View>
                ),
            };
        }
        const fields = Object.entries(check.envelope.fields);
        const required = check.envelope.approvers.required;
        return {
            checking: false,
            canApprove: true,
            body: (
                <>
                    <View style={styles.signedRow}>
                        <Ionicons name="shield-checkmark" size={16} color={COLORS.success} />
                        <Text style={styles.signedBy}>{t('trustLayer.approvalInbox.gateSignedBy', { domain: check.envelope.gate })}</Text>
                    </View>
                    <Text style={styles.gateHint}>{t('trustLayer.approvalInbox.gateHint')}</Text>
                    {/* The GATE's own text — never agent-written. */}
                    <Text style={styles.description}>{check.envelope.text}</Text>
                    {fields.length > 0 && (
                        <View style={styles.fieldsBox}>
                            <Text style={styles.fieldsTitle}>{t('trustLayer.approvalInbox.gateFields')}</Text>
                            {fields.map(([k, v]) => (
                                <View key={k} style={styles.fieldRow}>
                                    <Text style={styles.fieldKey}>{k}</Text>
                                    <Text style={styles.fieldValue} selectable>{fieldValue(v)}</Text>
                                </View>
                            ))}
                        </View>
                    )}
                    <Text style={styles.count}>
                        {t('trustLayer.approvalInbox.gateCount', { done: Math.min(req.approvals ?? 0, required), required })}
                    </Text>
                </>
            ),
        };
    };

    return (
        <SafeAreaView style={styles.safe} edges={['top']}>
            <View style={styles.header}>
                <BackButton onPress={() => navigation.goBack()} />
                <Text style={styles.headerTitle} numberOfLines={1}>{t('trustLayer.approvalInbox.title')}</Text>
                <View style={{ width: BACK_BUTTON_SIZE }} />
            </View>

            <ScrollView
                contentContainerStyle={styles.body}
                refreshControl={<RefreshControl refreshing={refreshing} onRefresh={onRefresh} tintColor={COLORS.platinum} />}
            >
                <Text style={styles.lede}>{t('trustLayer.approvalInbox.subtitle')}</Text>

                {loading ? (
                    <View style={styles.center}><ActivityIndicator color={COLORS.platinum} /></View>
                ) : requests.length === 0 ? (
                    <View style={styles.center}>
                        <Ionicons name="checkmark-done-circle-outline" size={40} color={COLORS.textMuted} />
                        <Text style={styles.empty}>{t('trustLayer.approvalInbox.empty')}</Text>
                    </View>
                ) : (
                    requests.map((req) => {
                        const busy = busyId === req.request_id;
                        const expired = req.expires_at_ms > 0 && req.expires_at_ms <= Date.now();
                        const gate = req.kind === 'gate_action' ? renderGateBody(req) : null;
                        const plainDigestValid = gate !== null || verifyApprovalDescriptionDigest(req.action_description, req.action_description_sha256);
                        const approveDisabled = busy || expired || (gate !== null && !gate.canApprove) || !plainDigestValid;
                        const rejectDisabled = busy || expired || (gate !== null && gate.checking);
                        return (
                            <View key={req.request_id} style={styles.card}>
                                <Text style={styles.fromAgent}>
                                    {t('trustLayer.approvalInbox.fromAgent', { agent: agentLabel(req.agent_wallet_id) })}
                                </Text>
                                {gate !== null ? gate.body : !plainDigestValid ? (
                                    <View style={styles.refusalBox}>
                                        <View style={styles.signedRow}>
                                            <Ionicons name="warning" size={16} color={COLORS.error} />
                                            <Text style={styles.refusalTitle}>{t('trustLayer.approvalInbox.gateUnverified')}</Text>
                                        </View>
                                    </View>
                                ) : (
                                    // The described action — the human sees WHAT it is approving.
                                    <Text style={styles.description}>{req.action_description}</Text>
                                )}
                                {gate === null && req.subject_pe_id && (
                                    <Text style={styles.subjectPe} numberOfLines={1} ellipsizeMode="middle">
                                        {t('trustLayer.approvalInbox.subjectPe', { id: req.subject_pe_id })}
                                    </Text>
                                )}
                                <Text style={[styles.expiry, expired && styles.expired]}>{formatExpiry(req.expires_at_ms, t)}</Text>
                                <View style={styles.actionRow}>
                                    {((gate === null && plainDigestValid) || (gate !== null && gate.canApprove)) && (
                                        <ActionTouchable
                                            style={[styles.approveBtn, approveDisabled && styles.disabled]}
                                            onPress={() => confirm(req, 'approved')}
                                            disabled={approveDisabled}
                                        >
                                            {busy ? <ActivityIndicator color={COLORS.black} /> : (
                                                <>
                                                    <Ionicons name="checkmark-done-circle" size={18} color={COLORS.black} />
                                                    <Text style={styles.approveBtnText}>{t('common.approve')}</Text>
                                                </>
                                            )}
                                        </ActionTouchable>
                                    )}
                                    <ActionTouchable
                                        style={[styles.rejectBtn, gate !== null && !gate.canApprove && styles.rejectOnly, rejectDisabled && styles.disabled]}
                                        onPress={() => confirm(req, 'rejected')}
                                        disabled={rejectDisabled}
                                    >
                                        <Text style={styles.rejectBtnText}>{t('common.reject')}</Text>
                                    </ActionTouchable>
                                </View>
                            </View>
                        );
                    })
                )}
            </ScrollView>
        </SafeAreaView>
    );
}

const styles = StyleSheet.create({
    safe: { flex: 1, backgroundColor: COLORS.background },
    header: {
        flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', paddingHorizontal: SPACING.l, paddingVertical: SPACING.s,
        backgroundColor: COLORS.background, borderBottomWidth: StyleSheet.hairlineWidth, borderBottomColor: COLORS.border,
    },
    headerTitle: { flex: 1, minWidth: 0, textAlign: 'center', color: COLORS.text, fontSize: 18, fontWeight: '700', marginHorizontal: SPACING.s },
    body: { padding: SPACING.l, paddingBottom: SPACING.xxxl },
    center: { alignItems: 'center', justifyContent: 'center', paddingVertical: SPACING.xxl, gap: SPACING.m },
    lede: { color: COLORS.textSecondary, fontSize: 14, lineHeight: 21, marginBottom: SPACING.l },
    empty: { color: COLORS.textMuted, fontSize: 14, textAlign: 'center' },
    card: {
        backgroundColor: 'rgba(18,21,26,0.70)', borderRadius: BORDER_RADIUS.l, padding: SPACING.l,
        borderWidth: 1, borderColor: 'rgba(200,205,214,0.08)', marginBottom: SPACING.m,
    },
    fromAgent: { color: COLORS.textSecondary, fontSize: 13, fontWeight: '600', marginBottom: SPACING.s },
    description: { color: COLORS.text, fontSize: 15, lineHeight: 22, fontWeight: '600' },
    subjectPe: { color: COLORS.textMuted, fontSize: 11, fontFamily: 'monospace', marginTop: SPACING.s },
    expiry: { color: COLORS.textMuted, fontSize: 12, marginTop: SPACING.s },
    expired: { color: COLORS.error },
    signedRow: { flexDirection: 'row', alignItems: 'center', gap: SPACING.xs, marginBottom: SPACING.xs },
    signedBy: { flex: 1, color: COLORS.success, fontSize: 13, fontWeight: '700' },
    gateHint: { color: COLORS.textMuted, fontSize: 12, lineHeight: 17, marginBottom: SPACING.s },
    fieldsBox: { marginTop: SPACING.m, padding: SPACING.m, borderRadius: BORDER_RADIUS.m, borderWidth: 1, borderColor: COLORS.border },
    fieldsTitle: { color: COLORS.platinum, fontSize: 12, fontWeight: '700', textTransform: 'uppercase', letterSpacing: 0.5, marginBottom: SPACING.xs },
    fieldRow: { flexDirection: 'row', gap: SPACING.s, paddingVertical: SPACING.xs },
    fieldKey: { color: COLORS.textSecondary, fontSize: 13, minWidth: 96 },
    fieldValue: { flex: 1, color: COLORS.text, fontSize: 13, fontWeight: '600' },
    count: { color: COLORS.textSecondary, fontSize: 13, fontWeight: '600', marginTop: SPACING.s },
    checkingRow: { flexDirection: 'row', alignItems: 'center', gap: SPACING.s, paddingVertical: SPACING.s },
    checkingText: { color: COLORS.textSecondary, fontSize: 13 },
    refusalBox: { padding: SPACING.m, borderRadius: BORDER_RADIUS.m, borderWidth: 1, borderColor: COLORS.error },
    refusalTitle: { flex: 1, color: COLORS.error, fontSize: 14, fontWeight: '700' },
    refusalBody: { color: COLORS.textSecondary, fontSize: 13, lineHeight: 19 },
    unreachableBox: { padding: SPACING.m, borderRadius: BORDER_RADIUS.m, borderWidth: 1, borderColor: COLORS.warning },
    unreachableTitle: { flex: 1, color: COLORS.warning, fontSize: 14, fontWeight: '700' },
    retryBtn: { flexDirection: 'row', alignItems: 'center', alignSelf: 'flex-start', gap: SPACING.xs, marginTop: SPACING.s, paddingVertical: SPACING.xs, paddingHorizontal: SPACING.m, borderRadius: BORDER_RADIUS.m, borderWidth: 1, borderColor: COLORS.platinum },
    retryBtnText: { color: COLORS.platinum, fontSize: 14, fontWeight: '600' },
    actionRow: { flexDirection: 'row', gap: SPACING.s, marginTop: SPACING.m },
    approveBtn: {
        flex: 1, minWidth: 0, flexDirection: 'row', alignItems: 'center', justifyContent: 'center', gap: SPACING.xs,
        backgroundColor: COLORS.platinum, borderRadius: BORDER_RADIUS.m, paddingVertical: SPACING.m, paddingHorizontal: SPACING.s,
    },
    approveBtnText: { flexShrink: 1, color: COLORS.black, fontSize: 14, fontWeight: '700', textAlign: 'center' },
    rejectBtn: {
        flexShrink: 1, paddingHorizontal: SPACING.l, alignItems: 'center', justifyContent: 'center',
        borderRadius: BORDER_RADIUS.m, borderWidth: 1, borderColor: COLORS.border,
    },
    rejectOnly: { flex: 1, paddingVertical: SPACING.m },
    rejectBtnText: { color: COLORS.textSecondary, fontSize: 14, fontWeight: '600', textAlign: 'center' },
    disabled: { opacity: 0.4 },
});
