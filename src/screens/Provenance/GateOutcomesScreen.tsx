/**
 * GateOutcomesScreen — what sites recorded after the person presented to them.
 *
 * A site the person presented to can record how it went: favorable (completed, paid) or adverse
 * (violated policy, exceeded scope, harmful output, security incident). Each row shows the site's
 * domain, the outcome, its date and whether it is favorable or adverse. Any outcome the person has
 * not contested yet, favorable or adverse, offers Contest: a statement in their own words
 * (biometric, up to 2,000 characters counted as the relay counts them), which then shows beside the
 * outcome everywhere the outcome shows. Nothing here hides or removes an outcome.
 *
 * The list follows the relay's pages to the end (Load more, or scrolling to the bottom). Opened from
 * a push or an attention row, the screen leads with that one outcome, fetched on its own when it is
 * not on a loaded page. A withdrawn outcome stays listed, marked withdrawn.
 *
 * SEEN: an outcome is marked seen only when the person opens it — taps it here, or arrives on it
 * from a push or an attention row. Loading the list marks nothing, so another new outcome keeps its
 * reminder until it is opened too. A new one is labelled New.
 */
import React, { useCallback, useMemo, useRef, useState } from 'react';
import {
    View, Text, StyleSheet, ScrollView, RefreshControl, ActivityIndicator, Alert, TextInput,
    type NativeScrollEvent, type NativeSyntheticEvent,
} from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { useNavigation, useFocusEffect, useRoute, type RouteProp } from '@react-navigation/native';
import { Ionicons } from '@expo/vector-icons';
import { useTranslation } from 'react-i18next';
import { COLORS, SPACING, BORDER_RADIUS } from '../../constants/theme';
import RelayAPIService, { type GateOutcome } from '../../services/RelayAPIService';
import BackButton, { BACK_BUTTON_SIZE } from '../../components/BackButton';
import { ActionTouchable } from '../../components/ScreenActions';
import { errorDisplayCopy } from '../../i18n/displayCopy';
import { withBiometricAction, assertBiometricAction } from '../../core/security/biometricAction';
import {
    canContestOutcome, contestStatementLength, contestStatementSendable, outcomeLabelKey, CONTEST_INPUT_MAX_UNITS,
} from '../../core/approvals/gateOutcomes';
import { markOutcomeOpened, seenOutcomeIds } from '../../core/approvals/gateOutcomeSeen';
import {
    loadFirstOutcomePage, loadNextOutcomePage, orderWithFocus, resolveFocusedOutcome, type FocusedOutcome, type OutcomeListState,
} from '../../core/approvals/gateOutcomesList';
import { CONTEST_STATEMENT_MAX_CODE_POINTS } from '../../core/presentation/gateWire';
import { requestAttentionRefresh } from '../../core/attention/attentionRefresh';
import type { AppParamList } from '../../navigation/types';

/** How close to the bottom (px) a scroll loads the next page. */
const LOAD_MORE_THRESHOLD = 240;

const fetchPage = (cursor: string | null) => RelayAPIService.getGateOutcomesPage(cursor);
const fetchOne = (id: string) => RelayAPIService.getGateOutcome(id);

export default function GateOutcomesScreen(): React.ReactElement {
    const { t } = useTranslation();
    const navigation = useNavigation();
    const route = useRoute<RouteProp<AppParamList, 'GateOutcomes'>>();
    const focusId = route.params?.outcomeId;
    const [list, setList] = useState<OutcomeListState>({ outcomes: [], nextCursor: null });
    const [focused, setFocused] = useState<FocusedOutcome>({ status: 'none' });
    const [seen, setSeen] = useState<ReadonlySet<string> | null>(null);
    const [loading, setLoading] = useState(true);
    const [refreshing, setRefreshing] = useState(false);
    const [loadError, setLoadError] = useState(false);
    const [loadingMore, setLoadingMore] = useState(false);
    const [moreError, setMoreError] = useState(false);
    const [contesting, setContesting] = useState<string | null>(null);
    const [statement, setStatement] = useState('');
    const [busy, setBusy] = useState(false);
    const listRef = useRef(list);
    listRef.current = list;
    const openedRef = useRef<Set<string>>(new Set());

    /** The person opened this outcome: it alone stops needing their attention. */
    const openOutcome = useCallback((id: string) => {
        setSeen((s) => (s?.has(id) ? s : new Set([...(s ?? []), id])));
        if (openedRef.current.has(id)) return;
        openedRef.current.add(id);
        void markOutcomeOpened(id).then(() => requestAttentionRefresh(true));
    }, []);

    const load = useCallback(async () => {
        try {
            const first = await loadFirstOutcomePage(fetchPage);
            setList(first);
            setMoreError(false);
            setLoadError(false);
            setSeen(await seenOutcomeIds());
            const f = await resolveFocusedOutcome(first.outcomes, focusId, fetchOne);
            setFocused(f);
            // Arriving on an outcome from a push or an attention row opens it.
            if (focusId && (f.status === 'loaded' || f.status === 'fetched')) openOutcome(focusId);
        } catch {
            setLoadError(true);
        }
    }, [focusId, openOutcome]);

    useFocusEffect(useCallback(() => {
        (async () => { await load(); setLoading(false); })();
    }, [load]));

    const onRefresh = useCallback(async () => {
        setRefreshing(true);
        await load();
        setRefreshing(false);
    }, [load]);

    const loadMore = useCallback(async () => {
        if (loadingMore || listRef.current.nextCursor === null) return;
        setLoadingMore(true);
        try {
            const next = await loadNextOutcomePage(listRef.current, fetchPage);
            setList(next);
            setMoreError(false);
        } catch {
            // The rows already loaded stay; the control offers the next page again.
            setMoreError(true);
        } finally {
            setLoadingMore(false);
        }
    }, [loadingMore]);

    const onScroll = useCallback((e: NativeSyntheticEvent<NativeScrollEvent>) => {
        const { layoutMeasurement, contentOffset, contentSize } = e.nativeEvent;
        if (!moreError && layoutMeasurement.height + contentOffset.y >= contentSize.height - LOAD_MORE_THRESHOLD) void loadMore();
    }, [loadMore, moreError]);

    // The outcome this screen was opened for leads the list, wherever it falls in the pages.
    const ordered = useMemo(
        () => orderWithFocus(list.outcomes, focusId, focused.status === 'fetched' ? focused.outcome : null),
        [list.outcomes, focusId, focused],
    );

    const outcomeLabel = useCallback((outcome: string) => {
        const key = outcomeLabelKey(outcome);
        return key ? t(key) : outcome;
    }, [t]);

    const submit = useCallback(async (o: GateOutcome) => {
        if (busy || !contestStatementSendable(statement)) return;
        setBusy(true);
        try {
            await withBiometricAction(t('gateOutcomes.contestBiometric'), async (biometricAction) => {
                assertBiometricAction(biometricAction);
                await RelayAPIService.contestGateOutcome(o.outcome_id, statement, biometricAction);
            }, undefined);
            setContesting(null);
            setStatement('');
            Alert.alert(t('gateOutcomes.contestDone'));
            await load();
        } catch (e) {
            Alert.alert(t('gateOutcomes.contestFailed'), errorDisplayCopy(e instanceof Error ? e.message : t('common.error')));
        } finally {
            setBusy(false);
        }
    }, [busy, load, statement, t]);

    const used = contestStatementLength(statement);
    const sendable = contestStatementSendable(statement);

    return (
        <SafeAreaView style={styles.safe} edges={['top']}>
            <View style={styles.header}>
                <BackButton onPress={() => navigation.goBack()} />
                <Text style={styles.headerTitle} numberOfLines={1}>{t('gateOutcomes.title')}</Text>
                <View style={{ width: BACK_BUTTON_SIZE }} />
            </View>
            <ScrollView
                contentContainerStyle={styles.body}
                keyboardShouldPersistTaps="handled"
                onScroll={onScroll}
                scrollEventThrottle={250}
                refreshControl={<RefreshControl refreshing={refreshing} onRefresh={onRefresh} tintColor={COLORS.platinum} />}
            >
                <Text style={styles.lede}>{t('gateOutcomes.subtitle')}</Text>
                {loading ? (
                    <View style={styles.center}><ActivityIndicator color={COLORS.platinum} /></View>
                ) : loadError ? (
                    <View style={styles.center}>
                        <Text style={styles.empty}>{t('gateOutcomes.loadError')}</Text>
                        <ActionTouchable style={styles.retryBtn} onPress={() => { setLoading(true); void load().finally(() => setLoading(false)); }}>
                            <Text style={styles.retryText}>{t('common.tryAgain')}</Text>
                        </ActionTouchable>
                    </View>
                ) : ordered.length === 0 && focused.status !== 'error' && focused.status !== 'not_found' ? (
                    <View style={styles.center}>
                        <Ionicons name="document-text-outline" size={40} color={COLORS.textMuted} />
                        <Text style={styles.empty}>{t('gateOutcomes.empty')}</Text>
                    </View>
                ) : (<>
                    {focused.status === 'not_found' && <Text style={styles.focusNote}>{t('gateOutcomes.focusNotFound')}</Text>}
                    {focused.status === 'error' && <Text style={styles.focusNote}>{t('gateOutcomes.focusLoadError')}</Text>}
                    {ordered.map((o) => {
                    const adverse = o.group === 'adverse';
                    const withdrawn = o.withdrawn === true;
                    const open = contesting === o.outcome_id;
                    const isNew = seen !== null && !withdrawn && !seen.has(o.outcome_id);
                    return (
                        <View key={o.outcome_id} style={[styles.card, adverse && !withdrawn && styles.adverseCard, withdrawn && styles.withdrawnCard, o.outcome_id === focusId && styles.focusCard]}>
                            <ActionTouchable onPress={() => openOutcome(o.outcome_id)}>
                                <View style={styles.row}>
                                    <Ionicons name={withdrawn ? 'remove-circle-outline' : adverse ? 'alert-circle' : 'checkmark-circle'} size={18}
                                        color={withdrawn ? COLORS.textMuted : adverse ? COLORS.error : COLORS.success} />
                                    <Text style={styles.domain} numberOfLines={1}>{o.gate_domain}</Text>
                                    {isNew && <Text style={styles.newBadge}>{t('gateOutcomes.newBadge')}</Text>}
                                    <Text style={[styles.group, { color: withdrawn ? COLORS.textMuted : adverse ? COLORS.error : COLORS.success }]}>
                                        {withdrawn ? t('gateOutcomes.withdrawn') : adverse ? t('gateOutcomes.adverse') : t('gateOutcomes.favorable')}
                                    </Text>
                                </View>
                                <Text style={[styles.outcome, withdrawn && styles.withdrawnText]}>{outcomeLabel(o.outcome)}</Text>
                                <Text style={styles.date}>{t('gateOutcomes.recordedOn', { date: new Date(o.occurred_at * 1000).toLocaleDateString() })}</Text>
                            </ActionTouchable>
                            {withdrawn && (
                                <Text style={styles.withdrawnNote}>
                                    {typeof o.withdrawn_at === 'number'
                                        ? t('gateOutcomes.withdrawnOn', { date: new Date(o.withdrawn_at * 1000).toLocaleDateString() })
                                        : t('gateOutcomes.withdrawnNote')}
                                </Text>
                            )}
                            {o.contested && (
                                <View style={styles.statementBox}>
                                    <Text style={styles.contestedLabel}>{t('gateOutcomes.contested')}</Text>
                                    {o.contest_statement ? <Text style={styles.statement}>{o.contest_statement}</Text> : null}
                                </View>
                            )}
                            {canContestOutcome(o) && !open && (
                                <ActionTouchable style={styles.contestBtn} onPress={() => { openOutcome(o.outcome_id); setContesting(o.outcome_id); setStatement(''); }}>
                                    <Ionicons name="chatbox-ellipses-outline" size={16} color={COLORS.platinum} />
                                    <Text style={styles.contestBtnText}>{t('gateOutcomes.contest')}</Text>
                                </ActionTouchable>
                            )}
                            {canContestOutcome(o) && open && (
                                <View style={styles.contestForm}>
                                    <Text style={styles.contestTitle}>{t('gateOutcomes.contestTitle')}</Text>
                                    <Text style={styles.contestHint}>{t('gateOutcomes.contestHint', { max: CONTEST_STATEMENT_MAX_CODE_POINTS })}</Text>
                                    <TextInput
                                        style={styles.input}
                                        value={statement}
                                        onChangeText={setStatement}
                                        placeholder={t('gateOutcomes.contestPlaceholder')}
                                        placeholderTextColor={COLORS.textMuted}
                                        maxLength={CONTEST_INPUT_MAX_UNITS}
                                        multiline
                                        editable={!busy}
                                    />
                                    <Text style={[styles.counter, used > CONTEST_STATEMENT_MAX_CODE_POINTS && styles.counterOver]}>
                                        {t('gateOutcomes.counter', { used, max: CONTEST_STATEMENT_MAX_CODE_POINTS })}
                                    </Text>
                                    <View style={styles.formRow}>
                                        <ActionTouchable
                                            style={[styles.submitBtn, (busy || !sendable) && styles.disabled]}
                                            onPress={() => void submit(o)}
                                            disabled={busy || !sendable}
                                        >
                                            {busy ? <ActivityIndicator color={COLORS.black} /> : <Text style={styles.submitText}>{t('gateOutcomes.contestSubmit')}</Text>}
                                        </ActionTouchable>
                                        <ActionTouchable style={styles.cancelBtn} onPress={() => { setContesting(null); setStatement(''); }} disabled={busy}>
                                            <Text style={styles.cancelText}>{t('common.cancel')}</Text>
                                        </ActionTouchable>
                                    </View>
                                </View>
                            )}
                        </View>
                    );
                    })}
                    {list.nextCursor !== null && (
                        <View style={styles.center}>
                            {moreError && <Text style={styles.empty}>{t('gateOutcomes.loadMoreError')}</Text>}
                            <ActionTouchable style={styles.retryBtn} onPress={() => { setMoreError(false); void loadMore(); }} disabled={loadingMore}>
                                {loadingMore ? <ActivityIndicator color={COLORS.platinum} /> : <Text style={styles.retryText}>{t('gateOutcomes.loadMore')}</Text>}
                            </ActionTouchable>
                        </View>
                    )}
                </>)}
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
    retryBtn: { paddingHorizontal: SPACING.l, paddingVertical: SPACING.s, borderRadius: BORDER_RADIUS.m, borderWidth: 1, borderColor: COLORS.border },
    retryText: { color: COLORS.platinum, fontSize: 14, fontWeight: '600' },
    card: {
        backgroundColor: 'rgba(18,21,26,0.70)', borderRadius: BORDER_RADIUS.l, padding: SPACING.l,
        borderWidth: 1, borderColor: 'rgba(200,205,214,0.08)', marginBottom: SPACING.m,
    },
    adverseCard: { borderColor: COLORS.error },
    withdrawnCard: { opacity: 0.7 },
    focusCard: { borderWidth: 2 },
    withdrawnText: { textDecorationLine: 'line-through', color: COLORS.textMuted },
    withdrawnNote: { color: COLORS.textSecondary, fontSize: 13, lineHeight: 19, marginTop: SPACING.s },
    row: { flexDirection: 'row', alignItems: 'center', gap: SPACING.s },
    domain: { flex: 1, minWidth: 0, color: COLORS.text, fontSize: 15, fontWeight: '700' },
    group: { fontSize: 12, fontWeight: '700', textTransform: 'uppercase', letterSpacing: 0.5 },
    outcome: { color: COLORS.text, fontSize: 14, marginTop: SPACING.s },
    date: { color: COLORS.textMuted, fontSize: 12, marginTop: SPACING.xs },
    statementBox: { marginTop: SPACING.m, padding: SPACING.m, borderRadius: BORDER_RADIUS.m, borderWidth: 1, borderColor: COLORS.border },
    contestedLabel: { color: COLORS.platinum, fontSize: 12, fontWeight: '700', textTransform: 'uppercase', letterSpacing: 0.5, marginBottom: SPACING.xs },
    statement: { color: COLORS.textSecondary, fontSize: 14, lineHeight: 20 },
    contestBtn: { flexDirection: 'row', alignItems: 'center', gap: SPACING.xs, alignSelf: 'flex-start', marginTop: SPACING.m, paddingVertical: SPACING.s },
    contestBtnText: { color: COLORS.platinum, fontSize: 14, fontWeight: '600' },
    contestForm: { marginTop: SPACING.m },
    contestTitle: { color: COLORS.text, fontSize: 14, fontWeight: '700' },
    contestHint: { color: COLORS.textMuted, fontSize: 12, lineHeight: 17, marginTop: SPACING.xs },
    input: {
        minHeight: 96, marginTop: SPACING.s, padding: SPACING.m, borderRadius: BORDER_RADIUS.m, borderWidth: 1, borderColor: COLORS.border,
        color: COLORS.text, fontSize: 14, textAlignVertical: 'top',
    },
    counter: { color: COLORS.textMuted, fontSize: 11, textAlign: 'right', marginTop: SPACING.xs },
    formRow: { flexDirection: 'row', gap: SPACING.s, marginTop: SPACING.s },
    submitBtn: {
        flex: 1, alignItems: 'center', justifyContent: 'center', backgroundColor: COLORS.platinum,
        borderRadius: BORDER_RADIUS.m, paddingVertical: SPACING.m,
    },
    submitText: { color: COLORS.black, fontSize: 14, fontWeight: '700' },
    cancelBtn: { paddingHorizontal: SPACING.l, alignItems: 'center', justifyContent: 'center', borderRadius: BORDER_RADIUS.m, borderWidth: 1, borderColor: COLORS.border },
    cancelText: { color: COLORS.textSecondary, fontSize: 14, fontWeight: '600' },
    disabled: { opacity: 0.4 },
    counterOver: { color: COLORS.error },
    newBadge: { color: COLORS.platinum, fontSize: 11, fontWeight: '700', textTransform: 'uppercase', letterSpacing: 0.5 },
    focusNote: { color: COLORS.textSecondary, fontSize: 13, lineHeight: 19, marginBottom: SPACING.m },
});
