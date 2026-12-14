/**
 * GateOutcomesScreen — what sites recorded after the person presented to them.
 *
 * A site the person presented to can record how it went: favorable (completed, paid) or adverse
 * (violated policy, exceeded scope, harmful output, security incident). Each row shows the site's
 * domain, the outcome, its date and whether it is favorable or adverse. An adverse outcome the
 * person has not contested offers Contest: a statement in their own words (biometric), which then
 * shows beside the outcome everywhere the outcome shows. Nothing here hides or removes an outcome.
 * Opened from a push or an attention row, the screen leads with that one outcome. A withdrawn
 * outcome stays listed, marked withdrawn. Every outcome the list shows is marked seen.
 */
import React, { useCallback, useMemo, useState } from 'react';
import { View, Text, StyleSheet, ScrollView, RefreshControl, ActivityIndicator, Alert, TextInput } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { useNavigation, useFocusEffect, useRoute, type RouteProp } from '@react-navigation/native';
import { Ionicons } from '@expo/vector-icons';
import { useTranslation } from 'react-i18next';
import { COLORS, SPACING, BORDER_RADIUS } from '../../constants/theme';
import RelayAPIService, { GATE_OUTCOME_CONTEST_MAX, type GateOutcome } from '../../services/RelayAPIService';
import BackButton, { BACK_BUTTON_SIZE } from '../../components/BackButton';
import { ActionTouchable } from '../../components/ScreenActions';
import { errorDisplayCopy } from '../../i18n/displayCopy';
import { withBiometricAction, assertBiometricAction } from '../../core/security/biometricAction';
import { canContestOutcome, outcomeLabelKey } from '../../core/approvals/gateOutcomes';
import { markOutcomesSeen } from '../../core/approvals/gateOutcomeSeen';
import { requestAttentionRefresh } from '../../core/attention/attentionRefresh';
import type { AppParamList } from '../../navigation/types';

export default function GateOutcomesScreen(): React.ReactElement {
    const { t } = useTranslation();
    const navigation = useNavigation();
    const route = useRoute<RouteProp<AppParamList, 'GateOutcomes'>>();
    const focusId = route.params?.outcomeId;
    const [outcomes, setOutcomes] = useState<GateOutcome[]>([]);
    const [loading, setLoading] = useState(true);
    const [refreshing, setRefreshing] = useState(false);
    const [loadError, setLoadError] = useState(false);
    const [contesting, setContesting] = useState<string | null>(null);
    const [statement, setStatement] = useState('');
    const [busy, setBusy] = useState(false);

    const load = useCallback(async () => {
        try {
            const rows = await RelayAPIService.getGateOutcomes();
            setOutcomes(rows);
            setLoadError(false);
            void markOutcomesSeen(rows.map((o) => o.outcome_id)).then(() => requestAttentionRefresh(true));
        } catch {
            setLoadError(true);
        }
    }, []);

    useFocusEffect(useCallback(() => {
        (async () => { await load(); setLoading(false); })();
    }, [load]));

    const onRefresh = useCallback(async () => {
        setRefreshing(true);
        await load();
        setRefreshing(false);
    }, [load]);

    // The outcome this screen was opened for leads the list.
    const ordered = useMemo(() => {
        if (!focusId) return outcomes;
        const focused = outcomes.filter((o) => o.outcome_id === focusId);
        return focused.length ? [...focused, ...outcomes.filter((o) => o.outcome_id !== focusId)] : outcomes;
    }, [outcomes, focusId]);

    const outcomeLabel = useCallback((outcome: string) => {
        const key = outcomeLabelKey(outcome);
        return key ? t(key) : outcome;
    }, [t]);

    const submit = useCallback(async (o: GateOutcome) => {
        const text = statement.trim();
        if (busy || text.length === 0 || text.length > GATE_OUTCOME_CONTEST_MAX) return;
        setBusy(true);
        try {
            await withBiometricAction(t('gateOutcomes.contestBiometric'), async (biometricAction) => {
                assertBiometricAction(biometricAction);
                await RelayAPIService.contestGateOutcome(o.outcome_id, text, biometricAction);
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
                ) : outcomes.length === 0 ? (
                    <View style={styles.center}>
                        <Ionicons name="document-text-outline" size={40} color={COLORS.textMuted} />
                        <Text style={styles.empty}>{t('gateOutcomes.empty')}</Text>
                    </View>
                ) : ordered.map((o) => {
                    const adverse = o.group === 'adverse';
                    const withdrawn = o.withdrawn === true;
                    const open = contesting === o.outcome_id;
                    return (
                        <View key={o.outcome_id} style={[styles.card, adverse && !withdrawn && styles.adverseCard, withdrawn && styles.withdrawnCard, o.outcome_id === focusId && styles.focusCard]}>
                            <View style={styles.row}>
                                <Ionicons name={withdrawn ? 'remove-circle-outline' : adverse ? 'alert-circle' : 'checkmark-circle'} size={18}
                                    color={withdrawn ? COLORS.textMuted : adverse ? COLORS.error : COLORS.success} />
                                <Text style={styles.domain} numberOfLines={1}>{o.gate_domain}</Text>
                                <Text style={[styles.group, { color: withdrawn ? COLORS.textMuted : adverse ? COLORS.error : COLORS.success }]}>
                                    {withdrawn ? t('gateOutcomes.withdrawn') : adverse ? t('gateOutcomes.adverse') : t('gateOutcomes.favorable')}
                                </Text>
                            </View>
                            <Text style={[styles.outcome, withdrawn && styles.withdrawnText]}>{outcomeLabel(o.outcome)}</Text>
                            <Text style={styles.date}>{t('gateOutcomes.recordedOn', { date: new Date(o.occurred_at * 1000).toLocaleDateString() })}</Text>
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
                                <ActionTouchable style={styles.contestBtn} onPress={() => { setContesting(o.outcome_id); setStatement(''); }}>
                                    <Ionicons name="chatbox-ellipses-outline" size={16} color={COLORS.platinum} />
                                    <Text style={styles.contestBtnText}>{t('gateOutcomes.contest')}</Text>
                                </ActionTouchable>
                            )}
                            {canContestOutcome(o) && open && (
                                <View style={styles.contestForm}>
                                    <Text style={styles.contestTitle}>{t('gateOutcomes.contestTitle')}</Text>
                                    <Text style={styles.contestHint}>{t('gateOutcomes.contestHint', { max: GATE_OUTCOME_CONTEST_MAX })}</Text>
                                    <TextInput
                                        style={styles.input}
                                        value={statement}
                                        onChangeText={setStatement}
                                        placeholder={t('gateOutcomes.contestPlaceholder')}
                                        placeholderTextColor={COLORS.textMuted}
                                        maxLength={GATE_OUTCOME_CONTEST_MAX}
                                        multiline
                                        editable={!busy}
                                    />
                                    <Text style={styles.counter}>{t('gateOutcomes.counter', { used: statement.length, max: GATE_OUTCOME_CONTEST_MAX })}</Text>
                                    <View style={styles.formRow}>
                                        <ActionTouchable
                                            style={[styles.submitBtn, (busy || statement.trim().length === 0) && styles.disabled]}
                                            onPress={() => void submit(o)}
                                            disabled={busy || statement.trim().length === 0}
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
});
