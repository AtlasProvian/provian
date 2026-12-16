// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {ProvianPVT9} from "./ProvianPVT9.sol";
import {ProvianProtocolPointerV2} from "./ProvianProtocolPointerV2.sol";
import {ProvianRestorationAuthorization} from "./ProvianRestorationAuthorization.sol";
import {RecoursePoolHistory} from "./RecoursePoolHistory.sol";
import {RecourseAddressConsent} from "./RecourseAddressConsent.sol";
import {RecourseIssuanceTickets} from "./RecourseIssuanceTickets.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {RecourseReserveAccounting, IRecourseReserveToken} from "./RecourseReserveAccounting.sol";

interface IRecourseIdentityAttestor { function ownerOf(address) external view returns(bytes32); function identityAttestor() external view returns (address); }
interface ISourceGuard { function predecessorSource() external view returns(address); }
interface ISourcePool { function pool() external view returns(address); }
interface IPreviousRecoursePool { function pvt() external view returns (address); }
interface IRecourseKernelAuthority {
    function registryOperator() external view returns(address);
    function ownerGuard() external view returns(ISourceGuard);
    function BOOTSTRAP_ADMIN() external view returns (address);
    function activeAdmin() external view returns (address);
    function restorationAuthority() external view returns (address);
    function ownerAuthorization() external view returns (ProvianRestorationAuthorization);
}

/// @notice Members' discretionary reserve. The kernel and custody roles move together at succession.
contract ProvianMemberRecoursePool is RecoursePoolHistory, RecourseAddressConsent, RecourseIssuanceTickets {
    ProvianPVT9 public immutable token;
    ProvianProtocolPointerV2 public immutable pointer;
    error Unauthorized();
    error InvalidInput();
    event RestorationDetermined(
        bytes32 indexed request,
        bytes32 indexed identity,
        bytes32 indexed occurrence,
        bool accepted,
        uint256 shortfall,
        bytes32 evidenceHash,
        uint256 revision
    );
    struct Determination {
        bytes32 request;
        bytes32 identity;
        bytes32 occurrence;
        uint256 shortfall;
        bytes32 evidenceHash;
        uint256 expectedRevision;
        uint256 membershipGeneration;
        uint256 lossBlock;
        uint256 lossMonth;
    }

    function pvt() external view returns (address) { return address(token); }
    function settlement() public view returns (address) { return pointer.component(9); }
    function registryOperator() public view returns (address) { return pointer.component(11); }
    function bootstrapAdmin() public view returns (address) {
        return IRecourseKernelAuthority(address(token)).BOOTSTRAP_ADMIN();
    }

    constructor(
        ProvianPVT9 token_,
        ProvianProtocolPointerV2 pointer_,
        MonthlyRule memory initialRule,
        PoolSnapshot memory snapshot
    ) RecoursePoolHistory(IRecourseReserveToken(address(token_)), snapshot) {
        if (address(token_).code.length == 0 || address(pointer_).code.length == 0) revert InvalidInput();
        token = token_;
        pointer = pointer_;
        if (snapshot.entries == 0) {
            if (initialRule.firstMonth != 0) revert InvalidInput();
            _scheduleMonthlyRule(initialRule, calendarMonth(block.timestamp));
        } else {
            ProvianRestorationAuthorization authorization = IRecourseKernelAuthority(address(token_)).ownerAuthorization();
            address source = IRecourseKernelAuthority(address(token_)).ownerGuard().predecessorSource();
            if (snapshot.afterBreak != authorization.cryptographicBreak()
                || snapshot.blockNumber != authorization.lastGoodBlock()
                || (source == authorization.predecessor()
                    ? IPreviousRecoursePool(snapshot.predecessor).pvt() != source
                    : ISourcePool(source).pool() != snapshot.predecessor)) revert InvalidInput();
        }
    }

    function _checkImportedBinding(address account, bytes32 id) internal view override {
        if (account == address(this) || account == address(token) || account == address(pointer)
            || pointer.isProtocolComponent(account) || pointer.isProtectedCustody(account)
            || pointer.retired(account)) revert InvalidPoolHistory();
        if (!poolSnapshot.afterBreak) {
            address registry = IRecourseKernelAuthority(address(token)).registryOperator();
            if (IRecourseIdentityAttestor(registry).ownerOf(account) != id) revert InvalidPoolHistory();
        }
    }

    function _importFence(uint8 kind, bytes32 digest) internal override {
        if (kind == 11) approvedLossEligibility[digest] = true;
        else cancelledIssuanceBatch[digest] = true;
    }

    function _auth() private view returns (ProvianRestorationAuthorization) {
        return IRecourseKernelAuthority(address(token)).ownerAuthorization();
    }

    function _onlyStanding() private view {
        if (msg.sender != address(standingMembership)) revert Unauthorized();
    }

    function bind(bytes32 identity, address account) external historyReady {
        if (msg.sender != registryOperator()) revert Unauthorized();
        if (
            identity == bytes32(0) || account == address(0)
                || pointer.isProtocolComponent(account) || pointer.isProtectedCustody(account)
                || pointer.retired(account)
                || (ownerOf[account] != bytes32(0) && ownerOf[account] != identity)
        ) revert InvalidInput();
        if (requiresSnapshotRecovery[identity]) {
            ProvianRestorationAuthorization auth = _auth();
            if (!auth.restoredIdentity(identity) || auth.recoveredDestination(identity) != account) {
                revert InvalidInput();
            }
            requiresSnapshotRecovery[identity] = false;
        }
        ownerOf[account] = identity;
        if (primaryAddress[identity] == address(0)) primaryAddress[identity] = account;
        _syncRecovery(identity);
        emit AddressBound(identity, account);
    }

    function _syncRecovery(bytes32 identity) private {
        ProvianRestorationAuthorization authorization = _auth();
        if (requiresSnapshotRecovery[identity]) {
            if (!authorization.restoredIdentity(identity)) revert InvalidInput();
            requiresSnapshotRecovery[identity] = false;
        }
        uint256 nonce = authorization.ownerAuthorizationNonce(identity);
        if (nonce <= recoveryNonce[identity]) return;
        address destination = authorization.recoveredDestination(identity);
        if (destination == address(0) || (ownerOf[destination] != bytes32(0) && ownerOf[destination] != identity)) {
            revert InvalidInput();
        }
        primaryAddress[identity] = destination;
        if (ownerOf[destination] == bytes32(0)) emit AddressBound(identity, destination);
        ownerOf[destination] = identity;
        recoveryNonce[identity] = nonce;
    }

    function _owner(bytes32 identity) private {
        _syncRecovery(identity);
        if (identity == bytes32(0) || msg.sender != primaryAddress[identity]) revert Unauthorized();
    }

    function _requireCurrent(uint256 revision, bool checkReady) private view {
        if (checkReady && !poolHistoryReady) revert InvalidPoolHistory();
        pointer.requireCurrent(revision, 8, address(this));
        pointer.requireCurrent(revision, 0, address(token));
    }

    function _active() private view {
        _requireCurrent(pointer.revision(), false);
    }

    function scheduleMembershipRule(MonthlyRule calldata rule) external historyReady {
        if (msg.sender != IRecourseKernelAuthority(address(token)).activeAdmin()) revert Unauthorized();
        _scheduleMonthlyRule(rule, calendarMonth(block.timestamp));
    }

    function _identityAttestor() private view returns (address attestor) {
        attestor = IRecourseIdentityAttestor(registryOperator()).identityAttestor();
        if (attestor == address(0) || attestor == IRecourseKernelAuthority(address(token)).restorationAuthority()) {
            revert InvalidInput();
        }
    }

    function _consentOwner(bytes32 binding) internal override returns (address) {
        if (!poolHistoryReady) revert InvalidPoolHistory();
        _syncRecovery(binding);
        return primaryAddress[binding];
    }

    function consentAccount(bytes32 binding) external view returns (address) {
        if (!poolHistoryReady) revert InvalidPoolHistory();
        ProvianRestorationAuthorization auth = _auth();
        if (requiresSnapshotRecovery[binding] && !auth.restoredIdentity(binding)) return address(0);
        if (auth.ownerAuthorizationNonce(binding) > recoveryNonce[binding]) return auth.recoveredDestination(binding);
        return primaryAddress[binding];
    }

    function _consentAttestor() internal view override returns (address) { return _identityAttestor(); }
    function _consentDomain() internal view override returns (address, address) { return (address(pointer), address(token)); }
    function _consentCurrent(uint256 revision) internal view override {
        _requireCurrent(revision, true);
    }
    function _consentRule(uint256 month) internal view override returns (bytes32) {
        return monthlyRule(month).signedRuleHash;
    }
    function _consentMonth() internal view override returns (uint256) { return calendarMonth(block.timestamp); }

    function _executeMembershipDebit(bytes32 binding, address payer, uint256 burn, uint256 reserve) internal override {
        if (burn != 0) {
            uint256 beforeBalance = token.balanceOf(payer);
            uint256 beforeSupply = token.totalSupply();
            token.burnFrom(payer, burn);
            if (token.balanceOf(payer) + burn != beforeBalance || token.totalSupply() + burn != beforeSupply) {
                revert InvalidInput();
            }
        }
        if (reserve != 0) _contributeReserve(binding, payer, reserve);
    }

    function setAddressConsent(ConsentAuthorization calldata, bytes calldata, bytes calldata) external pure override {
        revert InvalidInput();
    }
    function consentDigest(ConsentAuthorization calldata) public pure override returns (bytes32) { revert InvalidInput(); }
    function executeMembershipDebit(DebitAuthorization calldata, bytes calldata, bytes calldata) external pure override {
        revert InvalidInput();
    }
    function cancelMembershipDebit(bytes32, uint256) external pure override { revert InvalidInput(); }
    function debitDigest(DebitAuthorization calldata) public pure override returns (bytes32) { revert InvalidInput(); }

    function applyStandingConsent(bytes32 binding, address account, uint256 nonce, bool joined)
        external
        returns (uint256)
    {
        _onlyStanding();
        _consentCurrent(pointer.revision());
        AddressConsent storage current = addressConsent[binding];
        if (current.nonce != nonce || (joined && _consentOwner(binding) != account) || (!joined && !current.joined)) {
            revert InvalidInput();
        }
        emit MembershipDebitCancelled(binding, debitNonce[binding]);
        ++current.nonce;
        ++debitNonce[binding];
        if (current.joined != joined) {
            current.joined = joined;
            if (joined) {
                ++current.generation;
                consentPeriods[binding][current.generation] = ConsentPeriod(block.number, 0);
            } else {
                consentPeriods[binding][current.generation].endBlock = block.number;
            }
            emit AddressConsentChanged(binding, current.generation, joined, nonce);
        } else {
            emit AddressConsentRenewed(binding, nonce);
        }
        return current.nonce;
    }

    function collectStandingDebit(DebitAuthorization calldata debit) external {
        _onlyStanding();
        _consentCurrent(debit.revision);
        if (_consentOwner(debit.binding) != debit.payer || debitNonce[debit.binding] != debit.nonce) revert InvalidInput();
        ++debitNonce[debit.binding];
        _executeMembershipDebit(debit.binding, debit.payer, debit.burn, debit.reserve);
        emit MembershipDebitExecuted(
            standingMembership.debitDigest(debit),
            debit.binding,
            debit.payer,
            debit.month,
            debit.burn,
            debit.reserve,
            debit.nonce
        );
    }

    function _issuanceDomain() internal view override returns (address, address, address) {
        return (address(pointer), address(token), settlement());
    }
    function _issuanceAttestor() internal view override returns (address) { return _identityAttestor(); }
    function _issuanceCurrent(uint256 revision) internal view override {
        _requireCurrent(revision, true);
        pointer.requireCurrent(revision, 9, settlement());
    }
    function _issuanceMonth() internal view override returns (uint256) { return calendarMonth(block.timestamp); }
    function _issuanceRule(uint256 month) internal view override returns (bytes32, uint16) {
        MonthlyRule memory rule = monthlyRule(month);
        return (rule.signedRuleHash, rule.earningsBps);
    }
    function _issuanceConsent(address account) internal view override returns (bool, uint256) {
        AddressConsent storage consent = addressConsent[ownerOf[account]];
        return (
            consent.joined
                && standingMembership.permitsEarnings(
                    ownerOf[account], monthlyRule(calendarMonth(block.timestamp)).earningsBps
                ),
            consent.nonce
        );
    }
    function _issuanceBatchRecord(bytes32 batchId) internal view override returns (bool, bytes32) {
        ProvianPVT9.BatchRecord memory record = token.getBatchRecord(batchId);
        return (record.settled, record.settlementDigest);
    }
    function _creditTicketContribution(address account, uint256 amount) internal override {
        if (amount != 0) _creditIssuanceReserve(ownerOf[account], amount);
    }
    function divertIssuance(address account, uint256 gross, uint256 contributorAmount)
        external
        historyReady
        returns (uint256)
    {
        return _consumeIssuanceTicket(account, gross, contributorAmount);
    }

    struct LossEligibility {
        Determination determination;
        bytes32 ruleHash;
        uint256 admissionLogIndex;
        uint256 lossLogIndex;
        uint256 closureLogIndex;
    }
    mapping(bytes32 => bool) public approvedLossEligibility;
    event LossEligibilityAdmitted(bytes32 indexed request, bytes32 indexed binding, bytes32 digest);

    function lossEligibilityDigest(LossEligibility calldata evidence) public view returns (bytes32) {
        return MessageHashUtils.toEthSignedMessageHash(
            sha256(
                abi.encode(
                    "Provian private membership at loss",
                    block.chainid,
                    address(pointer),
                    address(token),
                    address(this),
                    evidence
                )
            )
        );
    }

    function admitLossEligibility(LossEligibility calldata evidence, bytes calldata signature) external historyReady {
        _active();
        Determination calldata d = evidence.determination;
        ConsentPeriod storage period = consentPeriods[d.identity][d.membershipGeneration];
        if (
            d.request == bytes32(0) || d.identity == bytes32(0) || d.occurrence == bytes32(0)
                || d.evidenceHash == bytes32(0) || period.startBlock == 0 || d.lossBlock < period.startBlock
                || d.lossBlock >= block.number
                || (d.lossBlock == period.startBlock && evidence.lossLogIndex <= evidence.admissionLogIndex)
                || (
                    period.endBlock != 0
                        && (
                            d.lossBlock > period.endBlock
                                || (d.lossBlock == period.endBlock && evidence.lossLogIndex >= evidence.closureLogIndex)
                        )
                ) || (period.endBlock == 0 && evidence.closureLogIndex != 0)
                || d.lossMonth > calendarMonth(block.timestamp)
                || evidence.ruleHash != monthlyRule(d.lossMonth).signedRuleHash
                || !SignatureChecker.isValidSignatureNow(_identityAttestor(), lossEligibilityDigest(evidence), signature)
        ) revert InvalidInput();
        approvedLossEligibility[sha256(abi.encode(d))] = true;
        emit LossEligibilityAdmitted(d.request, d.identity, lossEligibilityDigest(evidence));
    }

    function withdrawRestoration(bytes32 request, bytes32 identity) external historyReady returns (uint256) {
        _active();
        _owner(identity);
        return _withdrawRestoration(request, identity, msg.sender);
    }

    function deliverRestoration(bytes32 request, bytes32 identity) external historyReady returns (uint256) {
        _active();
        _syncRecovery(identity);
        return _withdrawRestoration(request, identity, primaryAddress[identity]);
    }

    function _authority() private view {
        if (IRecourseKernelAuthority(address(token)).activeAdmin() == address(0)
            || msg.sender != IRecourseKernelAuthority(address(token)).restorationAuthority()) revert Unauthorized();
    }

    function determine(Determination[] calldata accepted) external historyReady {
        _active();
        _authority();
        bytes32[] memory requests = new bytes32[](accepted.length);
        bytes32[] memory identities = new bytes32[](accepted.length);
        uint256[] memory shortfalls = new uint256[](accepted.length);
        for (uint256 i; i < accepted.length; ++i) {
            Determination calldata d = accepted[i];
            if (d.shortfall == 0) revert InvalidInput();
            _record(d, true);
            requests[i] = d.request;
            identities[i] = d.identity;
            shortfalls[i] = d.shortfall;
        }
        _allocateRestorations(requests, identities, shortfalls);
    }

    function recordReversalOnly(Determination calldata d) external historyReady {
        _active();
        _authority();
        if (d.shortfall != 0) revert InvalidInput();
        _record(d, true);
    }

    function decline(Determination calldata d) external historyReady {
        _active();
        _authority();
        _record(d, false);
    }

    function _record(Determination calldata d, bool accepted) private {
        if (
            d.request == bytes32(0) || d.identity == bytes32(0) || primaryAddress[d.identity] == address(0)
                || d.occurrence == bytes32(0) || d.evidenceHash == bytes32(0) || determined[d.request]
                || occurrenceDetermined[d.identity][d.occurrence] || outcomeRevision[d.identity] != d.expectedRevision
        ) revert InvalidInput();
        ProvianRestorationAuthorization authorization = _auth();
        if (!authorization.reversalHistoryReady()) revert InvalidInput();
        if (accepted) {
            _syncRecovery(d.identity);
            bytes32 outcome =
                sha256(abi.encode(d.request, d.identity, primaryAddress[d.identity], d.shortfall, d.evidenceHash));
            if (!approvedLossEligibility[sha256(abi.encode(d))] || authorization.reversalOutcome(d.request) != outcome) {
                revert InvalidInput();
            }
        }
        determined[d.request] = true;
        occurrenceDetermined[d.identity][d.occurrence] = true;
        emit RestorationDetermined(
            d.request, d.identity, d.occurrence, accepted, d.shortfall, d.evidenceHash, ++outcomeRevision[d.identity]
        );
    }

    function calendarMonth(uint256 timestamp) public pure returns (uint256) {
        uint256 z = timestamp / 1 days + 719468;
        uint256 era = z / 146097;
        uint256 doe = z - era * 146097;
        uint256 yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        uint256 year = yoe + era * 400;
        uint256 doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        uint256 mp = (5 * doy + 2) / 153;
        uint256 month = mp < 10 ? mp + 3 : mp - 9;
        if (month <= 2) ++year;
        return year * 12 + month - 1;
    }
}
