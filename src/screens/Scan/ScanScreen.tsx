/**
 * ScanScreen — the Home scan button: one camera for every code Provian opens.
 *
 * A gate's challenge opens the present-and-burn screen with the request filled in; a WalletConnect
 * code opens Connect; a computer pairing code opens pairing; a promise opens the promise import; a
 * wallet address opens Send with the address filled in and its chain picked. Anything else says so
 * and keeps scanning. The routing rule is `core/scan/scanRouter.ts`; the screens it opens do their own
 * checks (the present screen verifies who is asking before any burn, Send checks the address).
 */
import React, { useCallback, useRef, useState } from 'react';
import { Alert, StyleSheet, Text, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';
import { CameraView, useCameraPermissions } from 'expo-camera';
import { StackActions, useFocusEffect, useNavigation } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import { useTranslation } from 'react-i18next';
import { Ionicons } from '@expo/vector-icons';
import type { AppParamList } from '../../navigation/types';
import { COLORS, SPACING, BORDER_RADIUS } from '../../constants/theme';
import BackButton from '../../components/BackButton';
import { PrimaryAction } from '../../components/ScreenActions';
import { routeScannedCode, type ScanRoute } from '../../core/scan/scanRouter';
import PromiseService from '../../core/promises/PromiseService';
import { deepLinkValidator } from '../../core/navigation/deepLinkValidator';
import { useWalletStore } from '../../store/walletStore';

const isPromiseCode = (data: string): boolean =>
    PromiseService.parseQRPayload(data) !== null || PromiseService.parseAcceptanceQRPayload(data) !== null;

export default function ScanScreen(): React.ReactElement {
    const { t } = useTranslation();
    const navigation = useNavigation<NativeStackNavigationProp<AppParamList>>();
    const [permission, requestPermission] = useCameraPermissions();
    const [busy, setBusy] = useState(false);
    // The camera reports the same code many times a second; one code is handled at a time.
    const lock = useRef(false);

    useFocusEffect(useCallback(() => { lock.current = false; setBusy(false); }, []));

    const open = useCallback(async (route: ScanRoute) => {
        switch (route.kind) {
            case 'challenge':
                navigation.dispatch(StackActions.replace('HumanPresentment', { challengeEnvelope: route.envelope, source: 'scan' }));
                return;
            case 'pairing':
                navigation.dispatch(StackActions.replace('ComputerPairing', { code: route.code }));
                return;
            case 'walletconnect':
                navigation.dispatch(StackActions.replace('WalletConnect', { uri: route.uri }));
                return;
            case 'promise_code':
                navigation.dispatch(StackActions.replace('ScanPromise', { initialData: route.data }));
                return;
            case 'promise_link': {
                // The share link's key rides the fragment; it is opened here, never sent anywhere.
                const link = deepLinkValidator(route.url);
                const d = link?.params?.d;
                const k = link ? new URLSearchParams(link.fragment).get('k') : null;
                if (!d || !k) throw new Error('promise_link_incomplete');
                const imported = await PromiseService.importPromiseFromShareLink(d, k, useWalletStore.getState().address ?? 'local:promise-import');
                if (!imported) throw new Error('promise_link_unreadable');
                navigation.dispatch(StackActions.replace('PromiseDetail', { promiseId: imported.id, openedAt: Date.now() }));
                return;
            }
            case 'address':
                navigation.dispatch(StackActions.replace('Send', route.address.chain === 'solana'
                    ? { prefillAddress: route.address.address, prefillChain: 'solana' }
                    : { prefillAddress: route.address.address, ...(route.address.chainId !== undefined ? { prefillChainId: route.address.chainId } : {}) }));
                return;
        }
    }, [navigation]);

    const onScanned = useCallback(({ data }: { data: string }) => {
        if (lock.current) return;
        lock.current = true;
        const route = routeScannedCode(data, isPromiseCode);
        if (!route) {
            Alert.alert(t('scan.unknownTitle'), t('scan.unknownBody'), [{ text: t('common.ok'), onPress: () => { lock.current = false; } }],
                { cancelable: true, onDismiss: () => { lock.current = false; } });
            return;
        }
        setBusy(true);
        open(route).catch(() => {
            setBusy(false);
            Alert.alert(t('scan.openFailedTitle'), t('scan.openFailedBody'), [{ text: t('common.ok'), onPress: () => { lock.current = false; } }],
                { cancelable: true, onDismiss: () => { lock.current = false; } });
        });
    }, [open, t]);

    return (
        <SafeAreaView style={styles.safe} edges={['top']}>
            <View style={styles.header}>
                <BackButton onPress={() => navigation.goBack()} />
                <Text style={styles.title}>{t('scan.title')}</Text>
            </View>
            {permission?.granted ? (
                <View style={styles.cameraWrap}>
                    <CameraView style={StyleSheet.absoluteFill} facing="back" barcodeScannerSettings={{ barcodeTypes: ['qr'] }}
                        onBarcodeScanned={busy ? undefined : onScanned} />
                    <View style={styles.frame} pointerEvents="none" />
                    <View style={styles.hintWrap} pointerEvents="none">
                        <Text style={styles.hint}>{t('scan.hint')}</Text>
                    </View>
                </View>
            ) : (
                <View style={styles.permission}>
                    <Ionicons name="scan-outline" size={48} color={COLORS.textSecondary} />
                    <Text style={styles.hint}>{t('scan.cameraBody')}</Text>
                    <PrimaryAction label={t('scan.allowCamera')} onPress={() => {
                        void requestPermission().then((r) => { if (!r.granted) Alert.alert(t('scan.cameraDeniedTitle'), t('scan.cameraDeniedBody')); });
                    }} />
                </View>
            )}
        </SafeAreaView>
    );
}

const styles = StyleSheet.create({
    safe: { flex: 1, backgroundColor: COLORS.background },
    header: { flexDirection: 'row', alignItems: 'center', gap: SPACING.s, paddingHorizontal: SPACING.l, paddingBottom: SPACING.m },
    title: { color: COLORS.text, fontSize: 20, fontWeight: '700' },
    cameraWrap: { flex: 1, overflow: 'hidden' },
    frame: { position: 'absolute', alignSelf: 'center', top: '22%', width: 240, height: 240, borderRadius: BORDER_RADIUS.l, borderWidth: 3, borderColor: COLORS.platinum },
    hintWrap: { position: 'absolute', left: 0, right: 0, bottom: SPACING.xxxl, alignItems: 'center', paddingHorizontal: SPACING.xl },
    hint: { color: COLORS.text, fontSize: 15, textAlign: 'center', lineHeight: 21 },
    permission: { flex: 1, alignItems: 'center', justifyContent: 'center', gap: SPACING.l, padding: SPACING.xl },
});
