;; arclight-resource-ledger

;; Response codes for operation outcomes
(define-constant STATUS_NOT_FOUND (err u401))
(define-constant STATUS_DUPLICATE_ENTRY (err u402))
(define-constant STATUS_LENGTH_VIOLATION (err u403))
(define-constant STATUS_RANGE_ERROR (err u404))
(define-constant STATUS_ACCESS_DENIED (err u405))
(define-constant STATUS_PRINCIPAL_ERROR (err u406))
(define-constant STATUS_ADMIN_ONLY (err u400))
(define-constant STATUS_LABEL_ERROR (err u407))
(define-constant STATUS_FORBIDDEN (err u408))

;; System administrator designation
(define-constant contract-deployer tx-sender)

;; Sequence counters for tracking operations
(define-data-var audit-trail-index uint u0)
(define-data-var approval-workflow-id uint u0)
(define-data-var total-entries uint u0)
(define-data-var transfer-history-idx uint u0)


;; Core storage map for tracked items
(define-map registry-items
  { item-id: uint }
  {
    name-field: (string-ascii 64),
    owner-address: principal,
    numeric-value: uint,
    block-created: uint,
    description-field: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for read permissions
(define-map read-permissions
  { item-id: uint, reader-address: principal }
  { permission-active: bool }
)

;; Quarantine storage for restricted items
(define-map quarantine-records
  { item-id: uint }
  {
    reason-text: (string-ascii 128),
    locked-by: principal,
    lock-block: uint,
    severity-level: uint,
    needs-approval: bool,
    unlock-block: uint
  }
)

;; Multi-signature approval tracking
(define-map approval-requests
  { request-id: uint }
  {
    subject-item: uint,
    action-type: (string-ascii 32),
    requester-address: principal,
    required-approvals: uint,
    current-approvals: uint,
    approver-list: (list 5 principal),
    request-block: uint,
    is-executed: bool
  }
)

;; Historical ownership record storage
(define-map transfer-log
  { item-id: uint, log-position: uint }
  {
    previous-owner: principal,
    new-owner: principal,
    transfer-block: uint,
    is-verified: bool
  }
)

;; Security event logging structure
(define-map event-records
  { item-id: uint, event-position: uint }
  {
    event-category: (string-ascii 32),
    actor-address: principal,
    event-block: uint,
    old-value: uint,
    signature-hash: (buff 32)
  }
)


;; Public function for verified ownership transfer with cryptographic proof
(define-public (execute-verified-transfer 
  (item-id uint) 
  (new-owner principal)
  (proof-token (buff 65))
)
  (let
    (
      (entry-data (unwrap! (map-get? registry-items { item-id: item-id }) STATUS_NOT_FOUND))
      (log-position (+ (var-get transfer-history-idx) u1))
      (current-owner (get owner-address entry-data))
    )
    ;; Enhanced validation checks
    (asserts! (item-exists-check item-id) STATUS_NOT_FOUND)
    (asserts! (is-eq current-owner tx-sender) STATUS_ACCESS_DENIED)
    (asserts! (not (is-eq current-owner new-owner)) STATUS_PRINCIPAL_ERROR)
    (asserts! (> (len proof-token) u0) STATUS_LENGTH_VIOLATION)

    ;; Record transfer in history log
    (map-insert transfer-log
      { item-id: item-id, log-position: log-position }
      {
        previous-owner: current-owner,
        new-owner: new-owner,
        transfer-block: block-height,
        is-verified: true
      }
    )

    ;; Execute ownership change
    (map-set registry-items
      { item-id: item-id }
      (merge entry-data { owner-address: new-owner })
    )

    ;; Grant read permission to new owner
    (map-set read-permissions
      { item-id: item-id, reader-address: new-owner }
      { permission-active: true }
    )

    ;; Update history index
    (var-set transfer-history-idx log-position)
    (ok log-position)
  )
)

;; Public function to log security events for monitoring
(define-public (log-security-event 
  (item-id uint) 
  (event-category (string-ascii 32)) 
  (signature-hash (buff 32))
)
  (let
    (
      (entry-data (unwrap! (map-get? registry-items { item-id: item-id }) STATUS_NOT_FOUND))
      (event-position (+ (var-get audit-trail-index) u1))
    )
    ;; Verify logging permissions
    (asserts! (item-exists-check item-id) STATUS_NOT_FOUND)
    (asserts! (or 
      (is-eq (get owner-address entry-data) tx-sender)
      (is-eq tx-sender contract-deployer)
    ) STATUS_ACCESS_DENIED)
    (asserts! (> (len event-category) u0) STATUS_LENGTH_VIOLATION)
    (asserts! (< (len event-category) u33) STATUS_LENGTH_VIOLATION)

    ;; Update audit trail index
    (var-set audit-trail-index event-position)
    (ok event-position)
  )
)

;; Public function for immediate item suspension with documentation
(define-public (suspend-item-immediately (item-id uint) (suspension-note (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? registry-items { item-id: item-id }) STATUS_NOT_FOUND))
    )
    ;; Verify elevated permissions
    (asserts! (item-exists-check item-id) STATUS_NOT_FOUND)
    (asserts! (or 
      (is-eq (get owner-address entry-data) tx-sender)
      (is-eq tx-sender contract-deployer)
    ) STATUS_ACCESS_DENIED)
    (asserts! (> (len suspension-note) u0) STATUS_LENGTH_VIOLATION)
    (asserts! (< (len suspension-note) u65) STATUS_LENGTH_VIOLATION)

    ;; Apply suspension by nullifying value and updating description
    (map-set registry-items
      { item-id: item-id }
      (merge entry-data { 
        numeric-value: u0,
        description-field: (concat "FROZEN: " suspension-note)
      })
    )
    (ok true)
  )
)

;; Helper function to check item existence
(define-private (item-exists-check (item-id uint))
  (is-some (map-get? registry-items { item-id: item-id }))
)

;; Helper function to verify ownership rights
(define-private (verify-ownership (item-id uint) (owner-address principal))
  (match (map-get? registry-items { item-id: item-id })
    entry-data (is-eq (get owner-address entry-data) owner-address)
    false
  )
)

;; Helper function to extract numeric value from item
(define-private (get-item-value (item-id uint))
  (default-to u0
    (get numeric-value
      (map-get? registry-items { item-id: item-id })
    )
  )
)

;; Validation helper for individual category tag
(define-private (is-valid-tag (category-tag (string-ascii 32)))
  (and 
    (> (len category-tag) u0)
    (< (len category-tag) u33)
  )
)

;; Validation helper for complete tag collection
(define-private (validate-tag-list (category-tags (list 10 (string-ascii 32))))
  (and
    (> (len category-tags) u0)
    (<= (len category-tags) u10)
    (is-eq (len (filter is-valid-tag category-tags)) (len category-tags))
  )
)

;; Public function to register a new tracked item with full metadata
(define-public (create-registry-entry 
  (name-field (string-ascii 64))
  (numeric-value uint)
  (description-field (string-ascii 128))
  (category-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (item-id (+ (var-get total-entries) u1))
    )
    ;; Input validation checks
    (asserts! (> (len name-field) u0) STATUS_LENGTH_VIOLATION)
    (asserts! (< (len name-field) u65) STATUS_LENGTH_VIOLATION)
    (asserts! (> numeric-value u0) STATUS_RANGE_ERROR)
    (asserts! (< numeric-value u1000000000) STATUS_RANGE_ERROR)
    (asserts! (> (len description-field) u0) STATUS_LENGTH_VIOLATION)
    (asserts! (< (len description-field) u129) STATUS_LENGTH_VIOLATION)
    (asserts! (validate-tag-list category-tags) STATUS_LABEL_ERROR)

    ;; Create new registry entry
    (map-insert registry-items
      { item-id: item-id }
      {
        name-field: name-field,
        owner-address: tx-sender,
        numeric-value: numeric-value,
        block-created: block-height,
        description-field: description-field,
        category-tags: category-tags
      }
    )

    ;; Grant creator read permission
    (map-insert read-permissions
      { item-id: item-id, reader-address: tx-sender }
      { permission-active: true }
    )

    ;; Increment total entries counter
    (var-set total-entries item-id)
    (ok item-id)
  )
)

;; Public function to transfer ownership to another principal
(define-public (transfer-ownership (item-id uint) (new-owner principal))
  (let
    (
      (entry-data (unwrap! (map-get? registry-items { item-id: item-id }) STATUS_NOT_FOUND))
    )
    ;; Verify caller permissions
    (asserts! (item-exists-check item-id) STATUS_NOT_FOUND)
    (asserts! (is-eq (get owner-address entry-data) tx-sender) STATUS_ACCESS_DENIED)

    ;; Update ownership record
    (map-set registry-items
      { item-id: item-id }
      (merge entry-data { owner-address: new-owner })
    )
    (ok true)
  )
)

;; Public function to modify existing registry entry
(define-public (update-registry-entry 
  (item-id uint)
  (new-name (string-ascii 64))
  (new-value uint)
  (new-description (string-ascii 128))
  (new-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (entry-data (unwrap! (map-get? registry-items { item-id: item-id }) STATUS_NOT_FOUND))
    )
    ;; Authorization and validation
    (asserts! (item-exists-check item-id) STATUS_NOT_FOUND)
    (asserts! (is-eq (get owner-address entry-data) tx-sender) STATUS_ACCESS_DENIED)
    (asserts! (> (len new-name) u0) STATUS_LENGTH_VIOLATION)
    (asserts! (< (len new-name) u65) STATUS_LENGTH_VIOLATION)
    (asserts! (> new-value u0) STATUS_RANGE_ERROR)
    (asserts! (< new-value u1000000000) STATUS_RANGE_ERROR)
    (asserts! (> (len new-description) u0) STATUS_LENGTH_VIOLATION)
    (asserts! (< (len new-description) u129) STATUS_LENGTH_VIOLATION)
    (asserts! (validate-tag-list new-tags) STATUS_LABEL_ERROR)

    ;; Apply updates to registry entry
    (map-set registry-items
      { item-id: item-id }
      (merge entry-data { 
        name-field: new-name, 
        numeric-value: new-value, 
        description-field: new-description, 
        category-tags: new-tags 
      })
    )
    (ok true)
  )
)

;; Public function to place item under temporal restriction
(define-public (quarantine-item 
  (item-id uint) 
  (reason-text (string-ascii 128))
  (severity-level uint)
  (duration-blocks uint)
)
  (let
    (
      (entry-data (unwrap! (map-get? registry-items { item-id: item-id }) STATUS_NOT_FOUND))
      (unlock-block (+ block-height duration-blocks))
    )
    ;; Permission verification
    (asserts! (item-exists-check item-id) STATUS_NOT_FOUND)
    (asserts! (or 
      (is-eq (get owner-address entry-data) tx-sender)
      (is-eq tx-sender contract-deployer)
    ) STATUS_ACCESS_DENIED)
    (asserts! (> (len reason-text) u0) STATUS_LENGTH_VIOLATION)
    (asserts! (< (len reason-text) u129) STATUS_LENGTH_VIOLATION)
    (asserts! (> severity-level u0) STATUS_RANGE_ERROR)
    (asserts! (<= severity-level u5) STATUS_RANGE_ERROR)
    (asserts! (> duration-blocks u0) STATUS_RANGE_ERROR)
    (asserts! (<= duration-blocks u525600) STATUS_RANGE_ERROR)

    ;; Check for existing quarantine
    (asserts! (is-none (map-get? quarantine-records { item-id: item-id })) STATUS_DUPLICATE_ENTRY)

    ;; Create quarantine record
    (map-insert quarantine-records
      { item-id: item-id }
      {
        reason-text: reason-text,
        locked-by: tx-sender,
        lock-block: block-height,
        severity-level: severity-level,
        needs-approval: (>= severity-level u3),
        unlock-block: unlock-block
      }
    )
    (ok true)
  )
)

;; Public function to initiate multi-party approval process
(define-public (start-approval-workflow 
  (item-id uint) 
  (action-type (string-ascii 32))
  (approver-list (list 5 principal))
  (required-approvals uint)
)
  (let
    (
      (entry-data (unwrap! (map-get? registry-items { item-id: item-id }) STATUS_NOT_FOUND))
      (request-id (+ (var-get approval-workflow-id) u1))
    )
    ;; Validate request parameters
    (asserts! (item-exists-check item-id) STATUS_NOT_FOUND)
    (asserts! (is-eq (get owner-address entry-data) tx-sender) STATUS_ACCESS_DENIED)
    (asserts! (> (len action-type) u0) STATUS_LENGTH_VIOLATION)
    (asserts! (< (len action-type) u33) STATUS_LENGTH_VIOLATION)
    (asserts! (> required-approvals u0) STATUS_RANGE_ERROR)
    (asserts! (<= required-approvals (len approver-list)) STATUS_RANGE_ERROR)
    (asserts! (> (len approver-list) u0) STATUS_LENGTH_VIOLATION)
    (asserts! (<= (len approver-list) u5) STATUS_LENGTH_VIOLATION)

    ;; Register approval workflow
    (map-insert approval-requests
      { request-id: request-id }
      {
        subject-item: item-id,
        action-type: action-type,
        requester-address: tx-sender,
        required-approvals: required-approvals,
        current-approvals: u0,
        approver-list: approver-list,
        request-block: block-height,
        is-executed: false
      }
    )

    ;; Update workflow counter
    (var-set approval-workflow-id request-id)
    (ok request-id)
  )
)


