import { ActionTouchable } from '../../components/ScreenActions';
import React, { useState, useEffect, useCallback } from 'react';
import {
    View,
    Text,
    StyleSheet,
    ScrollView,
    TextInput,
    Alert,
    Modal,
    RefreshControl,
    ActivityIndicator,
    KeyboardAvoidingView,
    Platform,
} from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { useFocusEffect } from '@react-navigation/native';
import { Ionicons } from '@expo/vector-icons';
import { LinearGradient } from 'expo-linear-gradient';
import * as Haptics from 'expo-haptics';
import { useTranslation } from 'react-i18next';
import { COLORS, SPACING, BORDER_RADIUS, GRADIENTS } from '../../constants/theme';
import AddressHistoryService, { Contact, ChainType } from '../../core/protection/AddressHistoryService';
import { detectAddressChain, validateAddress } from '../../core/chains/AddressValidator';
import { useWalletStore } from '../../store/walletStore';
import { useTheme } from '../../theme';
import BackButton from '../../components/BackButton';

const ContactsScreen = ({ navigation }: any) => {
    const { t } = useTranslation();
    const { colors: themeColors } = useTheme();
    const { solanaAddress } = useWalletStore();

    const backgroundGradient = GRADIENTS.backgroundDiagonal;
    const [favorites, setFavorites] = useState<Contact[]>([]);
    const [recentAddresses, setRecentAddresses] = useState<Contact[]>([]);
    const [allContacts, setAllContacts] = useState<Contact[]>([]);
    const [refreshing, setRefreshing] = useState(false);
    const [loading, setLoading] = useState(true);

    // Add contact modal
    const [showAddModal, setShowAddModal] = useState(false);
    const [newContactName, setNewContactName] = useState('');
    const [newContactAddress, setNewContactAddress] = useState('');
    const [newContactChain, setNewContactChain] = useState<ChainType>('evm');
    const [saving, setSaving] = useState(false);

    const loadData = useCallback(async () => {
        try {
            const sender = solanaAddress ?? undefined;
            const [favs, recent, contacts] = await Promise.all([
                AddressHistoryService.getFavorites(sender),
                AddressHistoryService.getRecentAddresses(5, sender),
                AddressHistoryService.getContactsWithHistory(sender),
            ]);

            setFavorites(favs);
            setRecentAddresses(recent.filter(r => !r.name)); // Only show non-contacts in recent
            setAllContacts(contacts);
        } catch (error) {
            console.error('[ContactsScreen] Failed to load:', error);
        } finally {
            setLoading(false);
        }
    }, [solanaAddress]);

    useFocusEffect(useCallback(() => {
        void loadData();
    }, [loadData]));

    const onRefresh = useCallback(async () => {
        setRefreshing(true);
        await loadData();
        setRefreshing(false);
    }, [loadData]);

    const handleToggleFavorite = async (contact: Contact) => {
        await Haptics.impactAsync(Haptics.ImpactFeedbackStyle.Light);
        await AddressHistoryService.toggleFavorite(contact.address);
        await loadData();
    };

    const handleDeleteContact = (contact: Contact) => {
        Alert.alert(
            t('contacts.deleteContact'),
            t('contacts.deleteContactConfirm', { name: contact.name }),
            [
                { text: t('common.cancel'), style: 'cancel' },
                {
                    text: t('common.delete'),
                    style: 'destructive',
                    onPress: async () => {
                        await AddressHistoryService.deleteContact(contact.address);
                        await Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success);
                        await loadData();
                    },
                },
            ]
        );
    };

    const handleSendToContact = (contact: Contact) => {
        navigation.navigate('Send', {
            prefillAddress: contact.address,
            prefillChain: contact.chain,
            prefillName: contact.name,
        });
    };

    const openAddModal = (prefill?: { address?: string; chain?: ChainType }) => {
        setNewContactName('');
        setNewContactAddress(prefill?.address ?? '');
        setNewContactChain(prefill?.chain ?? 'evm');
        setShowAddModal(true);
    };

    const handleAddRecentToContacts = (recent: Contact) => {
        openAddModal({
            address: recent.address,
            chain: recent.chain || 'evm',
        });
    };

    const handleViewContact = (contact: Contact) => {
        navigation.navigate('ContactDetail', { contact });
    };

    const handleSaveNewContact = async () => {
        const trimmedName = newContactName.trim();
        const trimmedAddress = newContactAddress.trim();
        if (!trimmedName) {
            Alert.alert(t('common.errorTitle'), t('contacts.enterName'));
            return;
        }
        if (!trimmedAddress) {
            Alert.alert(t('common.errorTitle'), t('contacts.enterAddress'));
            return;
        }

        const expectedChain = newContactChain === 'solana' ? 'solana' : 'ethereum';
        const validation = validateAddress(trimmedAddress, expectedChain);
        if (!validation.isValid) {
            if (validation.detectedChain === 'ethereum' && newContactChain === 'solana') {
                Alert.alert(t('common.errorTitle'), t('contacts.addressChainMismatch', { network: t('contacts.evmNetwork') }));
                return;
            }
            if (validation.detectedChain === 'solana' && newContactChain === 'evm') {
                Alert.alert(t('common.errorTitle'), t('contacts.addressChainMismatch', { network: t('contacts.solanaNetwork') }));
                return;
            }
            Alert.alert(
                t('common.errorTitle'),
                newContactChain === 'solana' ? t('contacts.invalidSolanaAddress') : t('contacts.invalidEvmAddress')
            );
            return;
        }

        setSaving(true);
        try {
            await AddressHistoryService.saveContact(
                trimmedAddress,
                trimmedName,
                newContactChain
            );
            await Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success);
            setShowAddModal(false);
            setNewContactName('');
            setNewContactAddress('');
            await loadData();
        } catch (error) {
            Alert.alert(t('common.errorTitle'), t('contacts.failedToSave'));
        } finally {
            setSaving(false);
        }
    };

    const formatAddress = (address: string): string => {
        if (address.length <= 12) return address;
        return `${address.slice(0, 6)}...${address.slice(-4)}`;
    };

    const formatUsd = (amount: number | undefined): string => {
        // no recorded USD (price unknown at send time) is " ", never $0.
        if (!amount || amount <= 0) return '—';
        if (amount < 1) return '<$1';
        return `$${Math.round(amount).toLocaleString()}`;
    };

    const renderContactCard = (contact: Contact, showAddButton = false) => {
        const shortChain = AddressHistoryService.getChainShortName(contact.chain);
        return (
            <ActionTouchable
                key={contact.id}
                style={styles.contactCard}
                onPress={() => contact.name ? handleViewContact(contact) : undefined}
                onLongPress={() => contact.name && handleDeleteContact(contact)}
                activeOpacity={contact.name ? 0.7 : 1}
            >
                <View style={styles.contactLeft}>
                    <View style={[styles.avatar, contact.isFavorite && styles.avatarFavorite]}>
                        {contact.name ? (
                            <Text style={styles.avatarText}>
                                {contact.name.charAt(0).toUpperCase()}
                            </Text>
                        ) : (
                            <Ionicons name="wallet-outline" size={18} color="#8B929E" />
                        )}
                    </View>
                    <View style={styles.contactInfo}>
                        {contact.name ? (
                            <>
                                <Text style={styles.contactName}>{contact.name}</Text>
                                <Text style={styles.contactAddress}>
                                    {formatAddress(contact.address)}
                                    {shortChain ? ` · ${shortChain}` : ''}
                                </Text>
                            </>
                        ) : (
                            <>
                                <Text style={styles.contactAddress}>
                                    {formatAddress(contact.address)}
                                </Text>
                                <Text style={styles.contactMeta}>
                                    {shortChain ? `${shortChain} · ` : ''}
                                    {formatUsd(contact.totalSentUsd)} {t('contacts.sentLower')}</Text>
                            </>
                        )}
                        {contact.lastSentAt && contact.name && (
                            <Text style={styles.contactMeta}>{t('contacts.lastPrefix')} {formatUsd(contact.totalSentUsd)} · {AddressHistoryService.formatRelativeTime(contact.lastSentAt)}
                            </Text>
                        )}
                    </View>
                </View>

                <View style={styles.contactActions}>
                    {contact.name && (
                        <ActionTouchable
                            style={styles.actionButton}
                            onPress={() => handleToggleFavorite(contact)}
                        >
                            <Ionicons
                                name={contact.isFavorite ? 'star' : 'star-outline'}
                                size={20}
                                color={contact.isFavorite ? '#E8A838' : '#8B929E'}
                            />
                        </ActionTouchable>
                    )}
                    {showAddButton && !contact.name && (
                        <ActionTouchable
                            style={[styles.actionButton, styles.addActionButton]}
                            onPress={() => handleAddRecentToContacts(contact)}
                        >
                            <Ionicons name="person-add" size={18} color="#4A8EE8" />
                        </ActionTouchable>
                    )}
                    <ActionTouchable
                        style={[styles.actionButton, styles.sendActionButton]}
                        onPress={() => handleSendToContact(contact)}
                    >
                        <Ionicons name="arrow-up" size={18} color="#4A8EE8" />
                    </ActionTouchable>
                </View>
            </ActionTouchable>
        );
    };

    const chainOptions: { value: ChainType; label: string }[] = [
        { value: 'evm', label: t('contacts.evmNetwork') },
        { value: 'solana', label: t('contacts.solanaNetwork') },
    ];

    return (
        <SafeAreaView style={styles.container}>
            <LinearGradient
                colors={backgroundGradient}
                style={StyleSheet.absoluteFill}
            />

            {/* Header */}
            <View style={styles.header}>
                <BackButton onPress={() => navigation.goBack()} />
                <Text style={styles.headerTitle}>{t('contacts.title')}</Text>
                <ActionTouchable style={styles.headerAction} onPress={() => openAddModal()}>
                    <Ionicons name="add" size={24} color="#4A8EE8" />
                </ActionTouchable>
            </View>

            <ScrollView
                contentContainerStyle={styles.content}
                refreshControl={
                    <RefreshControl refreshing={refreshing} onRefresh={onRefresh} tintColor="#4A8EE8" />
                }
            >
                {/* Favorites Section */}
                {favorites.length > 0 && (
                    <View style={styles.section}>
                        <View style={styles.sectionHeader}>
                            <Ionicons name="star" size={16} color="#E8A838" />
                            <Text style={styles.sectionTitle}>{t('contacts.favorites')}</Text>
                        </View>
                        {favorites.map(contact => renderContactCard(contact))}
                    </View>
                )}

                {/* Recent Addresses Section */}
                {recentAddresses.length > 0 && (
                    <View style={styles.section}>
                        <View style={styles.sectionHeader}>
                            <Ionicons name="time" size={16} color="#9CA3AF" />
                            <Text style={styles.sectionTitle}>{t('contacts.recent')}</Text>
                        </View>
                        {recentAddresses.map(contact => renderContactCard(contact, true))}
                    </View>
                )}

                {/* All Contacts Section */}
                <View style={styles.section}>
                    <View style={styles.sectionHeader}>
                        <Ionicons name="people" size={16} color="#9CA3AF" />
                        <Text style={styles.sectionTitle}>{t('contacts.allContacts')}</Text>
                        <Text style={styles.sectionCount}>{allContacts.length}</Text>
                    </View>
                    {loading ? (
                        <View style={styles.loadingState}>
                            <ActivityIndicator color="#4A8EE8" />
                        </View>
                    ) : allContacts.length > 0 ? (
                        allContacts.map(contact => renderContactCard(contact))
                    ) : (
                        <View style={styles.emptyState}>
                            <Ionicons name="people" size={48} color="#9CA3AF" />
                            <Text style={styles.emptyText}>{t('contacts.noContacts')}</Text>
                            <Text style={styles.emptySubtext}>
                                {t('contacts.addToSendFaster')}
                            </Text>
                            <ActionTouchable
                                style={styles.emptyButton}
                                onPress={() => openAddModal()}
                            >
                                <Ionicons name="add" size={20} color={COLORS.onPrimary} />
                                <Text style={styles.emptyButtonText}>{t('contacts.add')}</Text>
                            </ActionTouchable>
                        </View>
                    )}
                </View>
            </ScrollView>

            {/* Add Contact Modal */}
            <Modal
                visible={showAddModal}
                animationType="slide"
                presentationStyle="pageSheet"
                onRequestClose={() => setShowAddModal(false)}
            >
                <KeyboardAvoidingView
                    style={styles.modalContainer}
                    behavior={Platform.OS === 'ios' ? 'padding' : undefined}
                >
                    <View style={styles.modalHeader}>
                        <ActionTouchable onPress={() => setShowAddModal(false)}>
                            <Text style={styles.modalCancel}>{t('common.cancel')}</Text>
                        </ActionTouchable>
                        <Text style={styles.modalTitle}>{t('contacts.add')}</Text>
                        <ActionTouchable onPress={handleSaveNewContact} disabled={saving}>
                            <Text style={[styles.modalSave, saving && styles.modalSaveDisabled]}>
                                {saving ? t('common.saving') : t('common.save')}
                            </Text>
                        </ActionTouchable>
                    </View>

                    <ScrollView style={styles.modalContent} keyboardShouldPersistTaps="handled">
                        <View style={styles.inputGroup}>
                            <Text style={styles.inputLabel}>{t('contacts.nameLabel')}</Text>
                            <TextInput
                                style={styles.input}
                                placeholder={t('contacts.namePlaceholder')}
                                placeholderTextColor="#9CA3AF"
                                value={newContactName}
                                onChangeText={setNewContactName}
                                autoFocus
                            />
                        </View>

                        <View style={styles.inputGroup}>
                            <Text style={styles.inputLabel}>{t('contacts.addressLabel')}</Text>
                            <TextInput
                                style={[styles.input, styles.inputMono]}
                                placeholder={
                                    newContactChain === 'solana'
                                        ? t('contacts.solanaAddressPlaceholder')
                                        : t('contacts.addressPlaceholder')
                                }
                                placeholderTextColor="#9CA3AF"
                                value={newContactAddress}
                                onChangeText={(text) => {
                                    setNewContactAddress(text);
                                    const detected = detectAddressChain(text.trim());
                                    if (detected === 'ethereum') {
                                        setNewContactChain('evm');
                                    } else if (detected === 'solana') {
                                        setNewContactChain('solana');
                                    }
                                }}
                                autoCapitalize="none"
                                autoCorrect={false}
                            />
                        </View>

                        <View style={styles.inputGroup}>
                            <Text style={styles.inputLabel}>{t('contacts.networkLabel')}</Text>
                            <View style={styles.chainSelector}>
                                {chainOptions.map(option => (
                                    <ActionTouchable
                                        key={option.value}
                                        style={[
                                            styles.chainOption,
                                            newContactChain === option.value && styles.chainOptionSelected
                                        ]}
                                        onPress={() => setNewContactChain(option.value)}
                                    >
                                        <Text style={[
                                            styles.chainOptionText,
                                            newContactChain === option.value && styles.chainOptionTextSelected
                                        ]}>
                                            {option.label}
                                        </Text>
                                    </ActionTouchable>
                                ))}
                            </View>
                        </View>
                    </ScrollView>
                </KeyboardAvoidingView>
            </Modal>
        </SafeAreaView>
    );
};

const styles = StyleSheet.create({
    // Right-hand header action, sized like BackButton so the title stays centered.
    headerAction: { width: 44, height: 44, alignItems: 'center', justifyContent: 'center' },
    container: {
        flex: 1,
        backgroundColor: '#0B0E14',
    },
    header: {
        flexDirection: 'row',
        justifyContent: 'space-between',
        alignItems: 'center',
        padding: SPACING.m,
    },
    headerTitle: {
        fontSize: 18,
        fontWeight: '700',
        color: COLORS.text,
    },
    content: {
        padding: SPACING.m,
        paddingBottom: SPACING.xl * 2,
    },
    section: {
        marginBottom: SPACING.xl,
    },
    sectionHeader: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: SPACING.xs,
        marginBottom: SPACING.s,
    },
    sectionTitle: {
        fontSize: 11,
        fontWeight: '600',
        color: '#9CA3AF',
        letterSpacing: 2,
        textTransform: 'uppercase',
    },
    sectionCount: {
        fontSize: 12,
        color: '#9CA3AF',
        marginLeft: 'auto',
    },
    contactCard: {
        backgroundColor: 'rgba(18,21,26,0.70)',
        padding: SPACING.m,
        borderRadius: 18,
        marginBottom: SPACING.s,
        flexDirection: 'row',
        justifyContent: 'space-between',
        alignItems: 'center',
        borderWidth: 1,
        borderColor: 'rgba(200,205,214,0.08)',
        shadowColor: '#000',
        shadowOpacity: 0.3,
        shadowRadius: 12,
        shadowOffset: { width: 0, height: 4 },
        elevation: 5,
    },
    contactLeft: {
        flexDirection: 'row',
        alignItems: 'center',
        flex: 1,
        gap: SPACING.m,
    },
    avatar: {
        width: 44,
        height: 44,
        borderRadius: 22,
        backgroundColor: 'rgba(18,21,26,0.70)',
        alignItems: 'center',
        justifyContent: 'center',
        borderWidth: 1,
        borderColor: 'rgba(200,205,214,0.08)',
    },
    avatarFavorite: {
        borderColor: '#E8A838',
        backgroundColor: 'rgba(255, 179, 0, 0.08)',
    },
    avatarText: {
        fontSize: 18,
        fontWeight: 'bold',
        color: '#4A8EE8',
    },
    contactInfo: {
        flex: 1,
    },
    contactName: {
        fontSize: 16,
        fontWeight: '600',
        color: COLORS.text,
        marginBottom: 2,
    },
    contactAddress: {
        fontSize: 13,
        color: '#8B929E',
        fontFamily: 'monospace',
    },
    contactMeta: {
        fontSize: 12,
        color: '#8B929E',
        marginTop: 2,
    },
    contactActions: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: SPACING.xs,
    },
    actionButton: {
        width: 36,
        height: 36,
        borderRadius: 18,
        alignItems: 'center',
        justifyContent: 'center',
    },
    addActionButton: {
        backgroundColor: 'rgba(74,142,232,0.10)',
    },
    sendActionButton: {
        backgroundColor: 'rgba(74,142,232,0.10)',
    },
    loadingState: {
        alignItems: 'center',
        paddingVertical: SPACING.xl * 2,
    },
    emptyState: {
        alignItems: 'center',
        paddingVertical: SPACING.xl * 2,
    },
    emptyText: {
        fontSize: 18,
        fontWeight: 'bold',
        color: COLORS.text,
        marginTop: SPACING.m,
    },
    emptySubtext: {
        fontSize: 14,
        color: '#8B929E',
        textAlign: 'center',
        marginTop: SPACING.s,
        marginBottom: SPACING.l,
    },
    emptyButton: {
        flexDirection: 'row',
        alignItems: 'center',
        gap: SPACING.s,
        backgroundColor: '#4A8EE8',
        paddingVertical: SPACING.s,
        paddingHorizontal: SPACING.l,
        borderRadius: 28,
        shadowColor: '#4A8EE8',
        shadowOpacity: 0.3,
        shadowRadius: 8,
        shadowOffset: { width: 0, height: 2 },
    },
    emptyButtonText: {
        fontSize: 14,
        fontWeight: '600',
        color: COLORS.onPrimary,
    },
    // Modal styles
    modalContainer: {
        flex: 1,
        backgroundColor: '#0B0E14',
    },
    modalHeader: {
        flexDirection: 'row',
        justifyContent: 'space-between',
        alignItems: 'center',
        padding: SPACING.m,
        borderBottomWidth: 1,
        borderBottomColor: 'rgba(200,205,214,0.08)',
    },
    modalCancel: {
        fontSize: 16,
        color: '#8B929E',
    },
    modalTitle: {
        fontSize: 18,
        fontWeight: '700',
        color: COLORS.text,
    },
    modalSave: {
        fontSize: 16,
        fontWeight: '600',
        color: '#4A8EE8',
    },
    modalSaveDisabled: {
        opacity: 0.5,
    },
    modalContent: {
        flex: 1,
        padding: SPACING.l,
    },
    inputGroup: {
        marginBottom: SPACING.xl,
    },
    inputLabel: {
        fontSize: 11,
        fontWeight: '600',
        color: '#9CA3AF',
        marginBottom: SPACING.s,
        letterSpacing: 2,
        textTransform: 'uppercase',
    },
    input: {
        backgroundColor: 'rgba(18,21,26,0.60)',
        borderRadius: 14,
        padding: SPACING.m,
        fontSize: 16,
        color: COLORS.text,
        borderWidth: 1,
        borderColor: 'rgba(42,48,56,1)',
    },
    inputMono: {
        fontFamily: 'monospace',
        fontSize: 14,
    },
    chainSelector: {
        flexDirection: 'row',
        flexWrap: 'wrap',
        gap: SPACING.s,
    },
    chainOption: {
        paddingVertical: SPACING.s,
        paddingHorizontal: SPACING.m,
        borderRadius: 14,
        backgroundColor: 'rgba(18,21,26,0.60)',
        borderWidth: 1,
        borderColor: 'rgba(42,48,56,1)',
    },
    chainOptionSelected: {
        borderColor: '#4A8EE8',
        backgroundColor: 'rgba(74,142,232,0.10)',
    },
    chainOptionText: {
        fontSize: 14,
        color: '#8B929E',
    },
    chainOptionTextSelected: {
        color: '#4A8EE8',
        fontWeight: '600',
    },
});

export default ContactsScreen;
