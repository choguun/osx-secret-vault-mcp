import Foundation
import Observation
import VaultCore
import VaultDomain

public struct PendingApprovalItem: Equatable, Identifiable, Sendable {
    public let id: UUID
    public let request: ApprovalConfirmationRequest
    public let expiresAt: Date
    public let isTouchIDSimulated: Bool

    public init(
        request: ApprovalConfirmationRequest,
        expiresAt: Date,
        isTouchIDSimulated: Bool
    ) {
        self.id = request.id
        self.request = request
        self.expiresAt = expiresAt
        self.isTouchIDSimulated = isTouchIDSimulated
    }

    public var allowsSessionApproval: Bool {
        if case .requireApprovalPerSession = request.policy {
            return true
        }
        return false
    }
}

private final class CancellationFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    func markCancelled() {
        lock.lock()
        cancelled = true
        lock.unlock()
    }
}

private struct BoundedUUIDSet {
    private let capacity: Int
    private var set: Set<UUID> = []
    private var order: [UUID] = []

    init(capacity: Int = 256) {
        self.capacity = max(1, capacity)
    }

    func contains(_ id: UUID) -> Bool {
        set.contains(id)
    }

    mutating func insert(_ id: UUID) {
        guard set.insert(id).inserted else { return }
        order.append(id)
        if order.count > capacity {
            let evicted = order.removeFirst()
            set.remove(evicted)
        }
    }
}

private struct BoundedDismissalMap {
    private let capacity: Int
    private var values: [UUID: ApprovalDenialReason] = [:]
    private var order: [UUID] = []

    init(capacity: Int = 256) {
        self.capacity = max(1, capacity)
    }

    mutating func set(_ reason: ApprovalDenialReason, for id: UUID) {
        if values[id] == nil {
            order.append(id)
        }
        values[id] = reason
        if order.count > capacity {
            let evicted = order.removeFirst()
            values.removeValue(forKey: evicted)
        }
    }

    mutating func take(_ id: UUID) -> ApprovalDenialReason? {
        guard let reason = values.removeValue(forKey: id) else {
            return nil
        }
        if let idx = order.firstIndex(of: id) {
            order.remove(at: idx)
        }
        return reason
    }
}

@MainActor
@Observable
public final class ApprovalCoordinator {
    private struct PendingEntry {
        let item: PendingApprovalItem
        let continuation: CheckedContinuation<ApprovalConfirmationDecision, Never>
    }

    public private(set) var activePrompt: PendingApprovalItem?
    public private(set) var queuedCount: Int = 0

    public var totalPendingCount: Int {
        (activePrompt == nil ? 0 : 1) + queuedCount
    }

    public let promptTimeoutSeconds: TimeInterval
    public let isTouchIDSimulated: Bool

    public var onPromptPresented: (@MainActor (PendingApprovalItem) -> Void)?

    private let clock: @Sendable () -> Date
    private var activeEntry: PendingEntry?
    private var queue: [PendingEntry] = []
    private var completedIDs = BoundedUUIDSet()
    private var pendingDismissalsBeforeEnqueue = BoundedDismissalMap()
    private var isShutDown = false

    public init(
        promptTimeoutSeconds: TimeInterval = 60,
        isTouchIDSimulated: Bool = false,
        clock: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.promptTimeoutSeconds = max(0.1, promptTimeoutSeconds)
        self.isTouchIDSimulated = isTouchIDSimulated
        self.clock = clock
    }

    public nonisolated func makeConfirmHandler() -> ApprovalConfirmHandler {
        { [weak self] request in
            guard let self else {
                return .deny(.userRejected)
            }
            return await self.requestConfirmation(request)
        }
    }

    public nonisolated func requestConfirmation(
        _ request: ApprovalConfirmationRequest
    ) async -> ApprovalConfirmationDecision {
        if Task.isCancelled {
            return .deny(.userRejected)
        }

        let cancellationFlag = CancellationFlag()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                Task { @MainActor [weak self] in
                    guard let self else {
                        continuation.resume(returning: .deny(.userRejected))
                        return
                    }
                    self.enqueue(
                        request: request,
                        continuation: continuation,
                        cancellationFlag: cancellationFlag
                    )
                }
            }
        } onCancel: {
            cancellationFlag.markCancelled()
            Task { @MainActor [weak self] in
                self?.dismissPrompt(id: request.id, reason: .userRejected)
            }
        }
    }

    @discardableResult
    public func resolveActive(with decision: ApprovalConfirmationDecision) -> Bool {
        guard let current = activeEntry else {
            return false
        }
        return resolvePrompt(id: current.item.id, with: decision)
    }

    @discardableResult
    public func resolvePrompt(id: UUID, with decision: ApprovalConfirmationDecision) -> Bool {
        guard let current = activeEntry, current.item.id == id else {
            return false
        }

        let normalizedDecision: ApprovalConfirmationDecision
        if decision == .approveForSession && !current.item.allowsSessionApproval {
            normalizedDecision = .approveOnce
        } else {
            normalizedDecision = decision
        }

        activeEntry = nil
        activePrompt = nil
        completedIDs.insert(current.item.id)
        current.continuation.resume(returning: normalizedDecision)
        promoteNextIfNeeded()
        return true
    }

    public func handlePromptEvent(_ event: ApprovalPromptEvent) {
        switch event {
        case .promptFinished(let id):
            dismissPrompt(id: id, reason: .timedOut)
        case .promptStarted, .sessionsChanged:
            break
        }
    }

    public func handlePromptFinished(id: UUID) {
        dismissPrompt(id: id, reason: .timedOut)
    }

    public func cancelAll() {
        isShutDown = true

        if let current = activeEntry {
            activeEntry = nil
            activePrompt = nil
            completedIDs.insert(current.item.id)
            current.continuation.resume(returning: .deny(.userRejected))
        }

        let queued = queue
        queue.removeAll()
        queuedCount = 0
        for entry in queued {
            completedIDs.insert(entry.item.id)
            entry.continuation.resume(returning: .deny(.userRejected))
        }
    }

    private func enqueue(
        request: ApprovalConfirmationRequest,
        continuation: CheckedContinuation<ApprovalConfirmationDecision, Never>,
        cancellationFlag: CancellationFlag
    ) {
        if isShutDown {
            completedIDs.insert(request.id)
            continuation.resume(returning: .deny(.userRejected))
            return
        }

        if let pendingReason = pendingDismissalsBeforeEnqueue.take(request.id) {
            completedIDs.insert(request.id)
            continuation.resume(returning: .deny(pendingReason))
            return
        }

        if cancellationFlag.isCancelled {
            completedIDs.insert(request.id)
            continuation.resume(returning: .deny(.userRejected))
            return
        }

        let deadline = max(
            request.requestedAt.addingTimeInterval(promptTimeoutSeconds),
            clock()
        )
        let item = PendingApprovalItem(
            request: request,
            expiresAt: deadline,
            isTouchIDSimulated: isTouchIDSimulated
        )
        let entry = PendingEntry(item: item, continuation: continuation)

        if activeEntry == nil {
            activeEntry = entry
            activePrompt = item
            onPromptPresented?(item)
        } else {
            queue.append(entry)
            queuedCount = queue.count
        }
    }

    private func dismissPrompt(id: UUID, reason: ApprovalDenialReason) {
        if completedIDs.contains(id) {
            return
        }

        if let current = activeEntry, current.item.id == id {
            activeEntry = nil
            activePrompt = nil
            completedIDs.insert(id)
            current.continuation.resume(returning: .deny(reason))
            promoteNextIfNeeded()
            return
        }

        if let index = queue.firstIndex(where: { $0.item.id == id }) {
            let removed = queue.remove(at: index)
            queuedCount = queue.count
            completedIDs.insert(id)
            removed.continuation.resume(returning: .deny(reason))
            return
        }

        recordPreEnqueueDismissal(id: id, reason: reason)
    }

    private func recordPreEnqueueDismissal(id: UUID, reason: ApprovalDenialReason) {
        pendingDismissalsBeforeEnqueue.set(reason, for: id)
    }

    private func promoteNextIfNeeded() {
        guard activeEntry == nil, !queue.isEmpty else {
            queuedCount = queue.count
            return
        }

        let next = queue.removeFirst()
        queuedCount = queue.count
        activeEntry = next
        activePrompt = next.item
        onPromptPresented?(next.item)
    }
}
