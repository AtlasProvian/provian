import { ActionTouchable } from '../../components/ScreenActions';
import { enumDisplayCopy } from '../../i18n/displayCopy';
/**
 * ClaimsScreen: the claims filed against an agent's performance bond.
 *
 * Signed in as the person linked to the agent, each claim shows its words and evidence. Anyone else
 * sees what is public: the claim's id, status, fee and dates.
 */

import React, { useCallback, useState } from 'react';
import { useFocusEffect } from '@react-navigation/native';
import {
    View,
    Text,
    StyleSheet,
    ScrollView,
    ActivityIndicator,
} from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { LinearGradient } from 'expo-linear-gradient';
import { Ionicons } from '@expo/vector-icons';
import { useTranslation } from 'react-i18next';
import { COLORS, GRADIENTS, SPACING, BORDER_RADIUS, SHADOWS } from '../../constants/theme';
import type { BondClaimsScreenProps } from '../../navigation/types';
import BackButton, { BACK_BUTTON_SIZE } from '../../components/BackButton';
import { LoadFailed } from '../../components/commons/LoadFailed';
import { claimHeading, type AgentBondClaim } from '../../core/agents/agentBond';
import RelayAPIService from '../../services/RelayAPIService';

const STATUS_COLORS: Record<string, string> = {
    filed: '#E8A838',
    upheld: '#4CC38A',
    dismissed: '#FF4444',
};

// i18n keys, resolved with t() at render (module scope has no translation state).
const STATUS_LABEL_KEYS: Record<string, string> = {
    filed: 'claims.statusPending',
    upheld: 'claims.statusUpheld',
    dismissed: 'claims.statusDismissed',
};

export default function ClaimsScreen({ navigation, route }: BondClaimsScreenProps) {
    const { t } = useTranslation();
    const { agentId } = route.params;
    const [claims, setClaims] = useState<AgentBondClaim[]>([]);
    const [loading, setLoading] = useState(true);
    const [loadFailed, setLoadFailed] = useState(false);
    const [openClaimId, setOpenClaimId] = useState<string | null>(null);

    const loadClaims = useCallback(async () => {
        try {
            setLoading(true);
            const details = await RelayAPIService.getAgentBond(agentId);
            setClaims(details?.claims ?? []);
            setLoadFailed(details !== null && details.signInFailed && details.claims.length === 0);
        } catch {
            setClaims([]);
            setLoadFailed(true);
        } finally {
            setLoading(false);
        }
    }, [agentId]);

    useFocusEffect(
        useCallback(() => {
            loadClaims();
        }, [loadClaims])
    );

    return (
        <SafeAreaView style={styles.container}>
            <LinearGradient colors={GRADIENTS.background} style={styles.gradient}>
                <View style={styles.header}>
                    <BackButton onPress={() => navigation.goBack()} color={COLORS.white} />
                    <Text style={styles.headerTitle}>{t('claims.headerTitle')}</Text>
                    <View style={{ width: BACK_BUTTON_SIZE }} />
                </View>

                <ScrollView style={styles.content} showsVerticalScrollIndicator={false}>
                    {loading ? (
                        <ActivityIndicator size="large" color={COLORS.primary} style={{ marginTop: 40 }} />
                    ) : loadFailed ? (
                        <LoadFailed onRetry={() => { void loadClaims(); }} />
                    ) : claims.length === 0 ? (
                        <View style={styles.card}>
                            <Ionicons name="document-text-outline" size={48} color={COLORS.textSecondary} style={{ alignSelf: 'center' }} />
                            <Text style={[styles.emptyText, { textAlign: 'center', marginTop: SPACING.m }]}>
                                {t('claims.emptyTitle')}
                            </Text>
                            <Text style={[styles.infoText, { textAlign: 'center', marginTop: SPACING.s }]}>
                                {t('claims.emptyInfo')}
                            </Text>
                        </View>
                    ) : (
                        claims.map((claim) => {
                            const open = openClaimId === claim.claim_id;
                            const statusColor = STATUS_COLORS[claim.status] ?? COLORS.textSecondary;
                            const filed = new Date(claim.created_at).toLocaleDateString();
                            return (
                                <ActionTouchable
                                    key={claim.claim_id}
                                    style={styles.card}
                                    accessibilityState={{ expanded: open }}
                                    onPress={() => setOpenClaimId(open ? null : claim.claim_id)}
                                >
                                    <View style={styles.claimHeader}>
                                        <View style={{ flex: 1 }}>
                                            <Text style={styles.claimDescription} numberOfLines={open ? undefined : 2}>
                                                {claimHeading(claim)}
                                            </Text>
                                            <Text style={styles.claimMeta}>
                                                {claim.evidence_pe_ids.length > 0
                                                    ? t('claims.evidenceMeta', { date: filed, count: claim.evidence_pe_ids.length })
                                                    : filed}
                                            </Text>
                                        </View>
                                        <View style={[styles.statusBadge, { backgroundColor: `${statusColor}20` }]}>
                                            <Text style={[styles.statusText, { color: statusColor }]}>
                                                {STATUS_LABEL_KEYS[claim.status] ? t(STATUS_LABEL_KEYS[claim.status]) : enumDisplayCopy(claim.status)}
                                            </Text>
                                        </View>
                                    </View>
                                    {open && (
                                        <View style={styles.claimDetails}>
                                            {claim.evidence_pe_ids.length > 0 && (
                                                <>
                                                    <Text style={styles.detailText}>
                                                        {t('claims.detailEvidence', { count: claim.evidence_pe_ids.length })}
                                                    </Text>
                                                    {claim.evidence_pe_ids.map((peId) => (
                                                        <Text key={peId} style={styles.evidenceId} selectable>{peId}</Text>
                                                    ))}
                                                </>
                                            )}
                                            <Text style={styles.detailText}>{t('claims.detailFilingFee', { fee: claim.filing_fee_pvt })}</Text>
                                            <Text style={styles.detailText}>{t('claims.detailFiled', { date: filed })}</Text>
                                            {claim.resolved_at !== undefined && (
                                                <Text style={styles.detailText}>
                                                    {t('claims.detailResolved', { date: new Date(claim.resolved_at).toLocaleDateString() })}
                                                </Text>
                                            )}
                                        </View>
                                    )}
                                    {claim.status === 'filed' && (
                                        <Text style={styles.pendingText}>
                                            {t('claims.awaitingAdjudication')}
                                        </Text>
                                    )}
                                </ActionTouchable>
                            );
                        })
                    )}

                    {/* Disclosure */}
                    <View style={[styles.card, { backgroundColor: 'rgba(255,255,255,0.03)' }]}>
                        <Ionicons name="information-circle-outline" size={16} color={COLORS.textSecondary} />
                        <Text style={styles.disclosureText}>
                            {t('claims.disclosure')}
                        </Text>
                    </View>
                </ScrollView>
            </LinearGradient>
        </SafeAreaView>
    );
}

const styles = StyleSheet.create({
    container: { flex: 1, backgroundColor: COLORS.background },
    gradient: { flex: 1 },
    header: {
        flexDirection: 'row',
        alignItems: 'center',
        justifyContent: 'space-between',
        paddingHorizontal: SPACING.l,
        paddingVertical: SPACING.m,
    },
    headerTitle: {
        fontSize: 18,
        fontWeight: '700',
        color: COLORS.white,
    },
    content: { flex: 1, paddingHorizontal: SPACING.l },
    card: {
        backgroundColor: COLORS.surface,
        borderRadius: BORDER_RADIUS.l,
        padding: SPACING.l,
        marginBottom: SPACING.m,
        ...SHADOWS.card,
    },
    claimHeader: {
        flexDirection: 'row',
        alignItems: 'flex-start',
    },
    claimDescription: {
        fontSize: 15,
        color: COLORS.white,
        fontWeight: '500',
        lineHeight: 20,
    },
    claimMeta: {
        fontSize: 12,
        color: COLORS.textSecondary,
        marginTop: 4,
    },
    claimDetails: { marginTop: SPACING.m },
    detailText: { fontSize: 13, color: COLORS.textSecondary, lineHeight: 20 },
    evidenceId: { fontSize: 12, color: COLORS.white, lineHeight: 18, marginLeft: SPACING.s },
    statusBadge: {
        paddingHorizontal: SPACING.m,
        paddingVertical: SPACING.xs,
        borderRadius: BORDER_RADIUS.m,
        marginLeft: SPACING.m,
    },
    statusText: {
        fontSize: 13,
        fontWeight: '600',
    },
    pendingText: {
        fontSize: 12,
        color: COLORS.textSecondary,
        fontStyle: 'italic',
        marginTop: SPACING.s,
    },
    emptyText: {
        fontSize: 16,
        color: COLORS.white,
        fontWeight: '600',
    },
    infoText: {
        fontSize: 14,
        color: COLORS.textSecondary,
        lineHeight: 20,
    },
    disclosureText: {
        fontSize: 12,
        color: COLORS.textSecondary,
        lineHeight: 18,
        marginTop: SPACING.xs,
    },
});
