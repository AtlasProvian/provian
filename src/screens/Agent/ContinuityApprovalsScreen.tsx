/**
 * ContinuityApprovalsScreen — the person approves (or rejects) carrying an agent's device history.
 *
 * An agent asks its linked person to approve a NEW device for the agent, or to carry its history
 * through a key change. Each request shows the agent, and for a device its name, platform and when
 * it was registered. Approve / Reject: biometric, then an EIP-191 signature by the person's own
 * wallet over the continuity approval message, posted to the relay. An agent credential alone can
 * never carry continuity; only this signature (or an already-bound device's hardware key) can.
 *
 * Below the requests: the person's own phones that sign for their presentations, each removable
 * (a lost or replaced phone never signs for them again; gates end sessions bound to it).
 */
import React, { useCallback, useState } from 'react';
import { View, Text, StyleSheet, ScrollView, RefreshControl, ActivityIndicator, Alert } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { useNavigation, useFocusEffect } from '@react-navigation/native';
import { Ionicons } from '@expo/vector-icons';
import { useTranslation } from 'react-i18next';
import { COLORS, SPACING, BORDER_RADIUS } from '../../constants/theme';
import RelayAPIService, { type ContinuityApprovalRequest, type PhoneDeviceKey } from '../../services/RelayAPIService';
import BackButton, { BACK_BUTTON_SIZE } from '../../components/BackButton';
import { ActionTouchable } from '../../components/ScreenActions';
import { errorDisplayCopy } from '../../i18n/displayCopy';
import { withBiometricAction, assertBiometricAction } from '../../core/security/biometricAction';
import SeedManager from '../../core/wallet/SeedManager';
import { ActionWallet } from '../../core/security/ActionWallet';
import { agentNameFor, loadAgentNameMap, type AgentNameMap } from '../../core/agents/agentNames';
import { requestAttentionRefresh } from '../../core/attention/attentionRefresh';
import { continuityApprovalMessage } from '../../core/approvals/continuityApproval';

export default function ContinuityApprovalsScreen(): React.ReactElement {
    const { t } = useTranslation();
    const navigation = useNavigation();
    const [requests, setRequests] = useState<ContinuityApprovalRequest[]>([]);
    const [loading, setLoading] = useState(true);
    const [refreshing, setRefreshing] = useState(false);
    const [busyId, setBusyId] = useState<string | null>(null);
    const [names, setNames] = useState<AgentNameMap>(new Map());
    const [phones, setPhones] = useState<PhoneDeviceKey[] | null>(null);
    const [currentDeviceId, setCurrentDeviceId] = useState<string | null>(null);
    const agentLabel = useCallback(
        (walletId: string) => agentNameFor(walletId, names) ?? t('attention.unknownAgent'),
        [names, t],
    );

    const load = useCallback(async () => {
        const [list, nameMap, mine] = await Promise.all([
            RelayAPIService.getContinuityApprovals(),
            loadAgentNameMap(),
            RelayAPIService.getPhoneDeviceKeys().catch(() => null),
        ]);
        setRequests(list);
        setNames(nameMap);
        // A failed read keeps the last list rather than showing "no phones".
        if (mine) {
            setPhones(mine.phones.sort((a, b) => b.bound_at_ms - a.bound_at_ms));
            setCurrentDeviceId(mine.currentDeviceId);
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

    const decide = useCallback(async (req: ContinuityApprovalRequest, decision: 'approved' | 'rejected') => {
        if (busyId) return;
        setBusyId(req.request_id);
        try {
            await withBiometricAction(decision === 'approved' ? t('continuityApprovals.biometricApprove') : t('continuityApprovals.biometricReject'), async (biometricAction) => {
                assertBiometricAction(biometricAction);
                const pk = await SeedManager.getEVMPrivateKey(biometricAction);
                const signature = await new ActionWallet(pk, biometricAction)
                    .signMessage(continuityApprovalMessage(req.agent_wallet_id, req.subject, req.request_id, decision));
                await RelayAPIService.resolveContinuityApproval(req.request_id, { decision, signature }, biometricAction);
                setRequests((prev) => prev.filter((r) => r.request_id !== req.request_id));
                requestAttentionRefresh();
                Alert.alert(decision === 'approved' ? t('continuityApprovals.approved') : t('continuityApprovals.rejected'));
                void load();
            }, undefined);
        } catch (e) {
            Alert.alert(t('continuityApprovals.failed'), errorDisplayCopy(e instanceof Error ? e.message : t('common.error')));
        } finally {
            setBusyId(null);
        }
    }, [busyId, load, t]);

    const confirm = useCallback((req: ContinuityApprovalRequest, decision: 'approved' | 'rejected') => {
        Alert.alert(
            t('continuityApprovals.reviewTitle'),
            t('continuityApprovals.reviewBody', { agent: agentLabel(req.agent_wallet_id) }),
            [
                { text: t('common.cancel'), style: 'cancel' },
                {
                    text: decision === 'approved' ? t('common.approve') : t('common.reject'),
                    style: decision === 'approved' ? 'default' : 'destructive',
                    onPress: () => void decide(req, decision),
                },
            ],
        );
    }, [agentLabel, decide, t]);

    const removePhone = useCallback((phone: PhoneDeviceKey) => {
        if (busyId) return;
        Alert.alert(t('continuityApprovals.phoneRemoveTitle'), t('continuityApprovals.phoneRemoveBody'), [
            { text: t('common.cancel'), style: 'cancel' },
            {
                text: t('continuityApprovals.phoneRemove'),
                style: 'destructive',
                onPress: () => void (async () => {
                    setBusyId(phone.device_id);
                    try {
                        await withBiometricAction(t('continuityApprovals.biometricRemovePhone'), async (biometricAction) => {
                            assertBiometricAction(biometricAction);
                            await RelayAPIService.revokePhoneDeviceKey(phone.device_id, biometricAction);
                            setPhones((prev) => (prev ?? []).map((p) => (p.device_id === phone.device_id ? { ...p, status: 'revoked' } : p)));
                            Alert.alert(t('continuityApprovals.phoneRemovedDone'));
                        }, undefined);
                    } catch (e) {
                        Alert.alert(t('continuityApprovals.failed'), errorDisplayCopy(e instanceof Error ? e.message : t('common.error')));
                    } finally {
                        setBusyId(null);
                    }
                })(),
            },
        ]);
    }, [busyId, t]);

    return (
        <SafeAreaView style={styles.safe} edges={['top']}>
            <View style={styles.header}>
                <BackButton onPress={() => navigation.goBack()} />
                <Text style={styles.headerTitle} numberOfLines={1}>{t('continuityApprovals.title')}</Text>
                <View style={{ width: BACK_BUTTON_SIZE }} />
            </View>
            <ScrollView
                contentContainerStyle={styles.body}
                refreshControl={<RefreshControl refreshing={refreshing} onRefresh={onRefresh} tintColor={COLORS.platinum} />}
            >
                <Text style={styles.lede}>{t('continuityApprovals.subtitle')}</Text>
                {loading ? (
                    <View style={styles.center}><ActivityIndicator color={COLORS.platinum} /></View>
                ) : requests.length === 0 ? (
                    <View style={styles.center}>
                        <Ionicons name="checkmark-done-circle-outline" size={40} color={COLORS.textMuted} />
                        <Text style={styles.empty}>{t('continuityApprovals.empty')}</Text>
                    </View>
                ) : requests.map((req) => {
                    const busy = busyId === req.request_id;
                    const agent = agentLabel(req.agent_wallet_id);
                    const isDevice = 'device_id' in req.subject;
                    return (
                        <View key={req.request_id} style={styles.card}>
                            <View style={styles.titleRow}>
                                <Ionicons name={isDevice ? 'hardware-chip-outline' : 'key-outline'} size={18} color={COLORS.platinum} />
                                <Text style={styles.title}>
                                    {isDevice ? t('continuityApprovals.newDeviceTitle', { agent }) : t('continuityApprovals.keyChangeTitle', { agent })}
                                </Text>
                            </View>
                            {isDevice ? (
                                <>
                                    <Text style={styles.detail}>{t('continuityApprovals.deviceName', { name: req.device?.device_name || t('continuityApprovals.deviceUnknown') })}</Text>
                                    {req.device?.platform ? <Text style={styles.detail}>{t('continuityApprovals.devicePlatform', { platform: req.device.platform })}</Text> : null}
                                    {req.device?.registered_at_ms ? (
                                        <Text style={styles.detail}>{t('continuityApprovals.deviceRegistered', { time: new Date(req.device.registered_at_ms).toLocaleString() })}</Text>
                                    ) : null}
                                    <Text style={styles.body2}>{t('continuityApprovals.newDeviceBody', { agent })}</Text>
                                </>
                            ) : (
                                <Text style={styles.body2}>{t('continuityApprovals.keyChangeBody', { agent })}</Text>
                            )}
                            {req.expires_at_ms > 0 && (
                                <Text style={styles.expiry}>{t('continuityApprovals.expires', { time: new Date(req.expires_at_ms).toLocaleString() })}</Text>
                            )}
                            <View style={styles.actionRow}>
                                <ActionTouchable style={[styles.approveBtn, busy && styles.disabled]} onPress={() => confirm(req, 'approved')} disabled={busy}>
                                    {busy ? <ActivityIndicator color={COLORS.black} /> : (
                                        <>
                                            <Ionicons name="checkmark-done-circle" size={18} color={COLORS.black} />
                                            <Text style={styles.approveBtnText}>{t('common.approve')}</Text>
                                        </>
                                    )}
                                </ActionTouchable>
                                <ActionTouchable style={[styles.rejectBtn, busy && styles.disabled]} onPress={() => confirm(req, 'rejected')} disabled={busy}>
                                    <Text style={styles.rejectBtnText}>{t('common.reject')}</Text>
                                </ActionTouchable>
                            </View>
                        </View>
                    );
                })}
                {phones !== null && (
                    <View style={styles.phones}>
                        <Text style={styles.sectionTitle}>{t('continuityApprovals.phonesTitle')}</Text>
                        <Text style={styles.lede}>{t('continuityApprovals.phonesBody')}</Text>
                        {phones.length === 0 ? (
                            <Text style={styles.empty}>{t('continuityApprovals.phonesEmpty')}</Text>
                        ) : phones.map((phone) => {
                            const busy = busyId === phone.device_id;
                            const active = phone.status === 'active';
                            return (
                                <View key={phone.device_id} style={styles.card}>
                                    <View style={styles.titleRow}>
                                        <Ionicons name="phone-portrait-outline" size={18} color={active ? COLORS.platinum : COLORS.textMuted} />
                                        <Text style={styles.title}>
                                            {phone.device_id === currentDeviceId ? t('continuityApprovals.phoneThis') : t('continuityApprovals.phoneOther')}
                                        </Text>
                                        {!active && <Text style={styles.removed}>{t('continuityApprovals.phoneRemovedState')}</Text>}
                                    </View>
                                    {phone.bound_at_ms > 0 && (
                                        <Text style={styles.detail}>{t('continuityApprovals.phoneSince', { time: new Date(phone.bound_at_ms).toLocaleString() })}</Text>
                                    )}
                                    {active && (
                                        <View style={styles.actionRow}>
                                            <ActionTouchable style={[styles.rejectBtn, styles.removeBtn, busy && styles.disabled]} onPress={() => removePhone(phone)} disabled={busy}>
                                                {busy ? <ActivityIndicator color={COLORS.textSecondary} /> : <Text style={styles.rejectBtnText}>{t('continuityApprovals.phoneRemove')}</Text>}
                                            </ActionTouchable>
                                        </View>
                                    )}
                                </View>
                            );
                        })}
                    </View>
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
    titleRow: { flexDirection: 'row', alignItems: 'center', gap: SPACING.s, marginBottom: SPACING.s },
    title: { flex: 1, color: COLORS.text, fontSize: 15, fontWeight: '700' },
    detail: { color: COLORS.textSecondary, fontSize: 13, marginTop: SPACING.xs },
    body2: { color: COLORS.text, fontSize: 14, lineHeight: 21, marginTop: SPACING.s },
    expiry: { color: COLORS.textMuted, fontSize: 12, marginTop: SPACING.s },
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
    rejectBtnText: { color: COLORS.textSecondary, fontSize: 14, fontWeight: '600', textAlign: 'center' },
    disabled: { opacity: 0.4 },
    phones: { marginTop: SPACING.xl },
    sectionTitle: { color: COLORS.text, fontSize: 16, fontWeight: '700', marginBottom: SPACING.s },
    removed: { color: COLORS.textMuted, fontSize: 12, fontWeight: '600' },
    removeBtn: { paddingVertical: SPACING.m },
});
