;; tenure-validation-infrastructure
(define-constant ERR_AUTHORITY_REQUIRED (err u400))
(define-constant ERR_RESOURCE_MISSING (err u401))
(define-constant ERR_ALREADY_EXISTS (err u402))
(define-constant ERR_SIZE_CONSTRAINT (err u403))
(define-constant ERR_VALUE_BOUNDS (err u404))
(define-constant ERR_UNAUTHORIZED (err u405))
(define-constant ERR_INVALID_PRINCIPAL (err u406))
(define-constant ERR_TAG_VALIDATION (err u407))
(define-constant ERR_PERMISSION_DENIED (err u408))

(define-constant system-administrator tx-sender)

(define-data-var total-registry-entries uint u0)
(define-data-var audit-trail-index uint u0)
(define-data-var transfer-history-counter uint u0)
(define-data-var collaborative-request-id uint u0)

(define-map registry-vault
  { entry-id: uint }
  {
    asset-name: (string-ascii 64),
    current-owner: principal,
    asset-worth: uint,
    registration-block: uint,
    descriptive-notes: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

(define-map access-control-matrix
  { entry-id: uint, requesting-party: principal }
  { permission-status: bool }
)

(define-map quarantine-records
  { entry-id: uint }
  {
    quarantine-justification: (string-ascii 128),
    enforcing-party: principal,
    quarantine-block: uint,
    severity-level: uint,
    manual-review-flag: bool,
    scheduled-release-block: uint
  }
)

(define-map transfer-lineage
  { entry-id: uint, sequence-number: uint }
  {
    previous-owner: principal,
    new-owner: principal,
    transfer-block: uint,
    authentication-status: bool
  }
)

(define-map security-event-log
  { entry-id: uint, event-sequence: uint }
  {
    event-category: (string-ascii 32),
    acting-principal: principal,
    occurrence-block: uint,
    previous-worth: uint,
    validation-hash: (buff 32)
  }
)

(define-map pending-multisig-requests
  { request-id: uint }
  {
    affected-entry: uint,
    action-description: (string-ascii 32),
    request-originator: principal,
    required-approvals: uint,
    current-approvals: uint,
    authorized-signers: (list 5 principal),
    request-block: uint,
    execution-status: bool
  }
)

(define-private (entry-exists-check (entry-id uint))
  (is-some (map-get? registry-vault { entry-id: entry-id }))
)

(define-private (ownership-validation (entry-id uint) (claiming-owner principal))
  (match (map-get? registry-vault { entry-id: entry-id })
    vault-record (is-eq (get current-owner vault-record) claiming-owner)
    false
  )
)

(define-private (extract-asset-worth (entry-id uint))
  (default-to u0
    (get asset-worth
      (map-get? registry-vault { entry-id: entry-id })
    )
  )
)

(define-private (single-tag-validation (category-tag (string-ascii 32)))
  (and 
    (> (len category-tag) u0)
    (< (len category-tag) u33)
  )
)

(define-private (tag-collection-validation (category-tags (list 10 (string-ascii 32))))
  (and
    (> (len category-tags) u0)
    (<= (len category-tags) u10)
    (is-eq (len (filter single-tag-validation category-tags)) (len category-tags))
  )
)

(define-public (initialize-new-entry 
  (asset-name (string-ascii 64))
  (asset-worth uint)
  (descriptive-notes (string-ascii 128))
  (category-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (entry-id (+ (var-get total-registry-entries) u1))
    )
    (asserts! (> (len asset-name) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len asset-name) u65) ERR_SIZE_CONSTRAINT)
    (asserts! (> asset-worth u0) ERR_VALUE_BOUNDS)
    (asserts! (< asset-worth u1000000000) ERR_VALUE_BOUNDS)
    (asserts! (> (len descriptive-notes) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len descriptive-notes) u129) ERR_SIZE_CONSTRAINT)
    (asserts! (tag-collection-validation category-tags) ERR_TAG_VALIDATION)

    (map-insert registry-vault
      { entry-id: entry-id }
      {
        asset-name: asset-name,
        current-owner: tx-sender,
        asset-worth: asset-worth,
        registration-block: block-height,
        descriptive-notes: descriptive-notes,
        category-tags: category-tags
      }
    )

    (map-insert access-control-matrix
      { entry-id: entry-id, requesting-party: tx-sender }
      { permission-status: true }
    )

    (var-set total-registry-entries entry-id)
    (ok entry-id)
  )
)

(define-public (execute-ownership-transfer (entry-id uint) (new-owner principal))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entry-id: entry-id }) ERR_RESOURCE_MISSING))
    )
    (asserts! (entry-exists-check entry-id) ERR_RESOURCE_MISSING)
    (asserts! (is-eq (get current-owner vault-record) tx-sender) ERR_UNAUTHORIZED)

    (map-set registry-vault
      { entry-id: entry-id }
      (merge vault-record { current-owner: new-owner })
    )
    (ok true)
  )
)

(define-public (modify-registry-entry 
  (entry-id uint)
  (updated-name (string-ascii 64))
  (updated-worth uint)
  (updated-notes (string-ascii 128))
  (updated-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entry-id: entry-id }) ERR_RESOURCE_MISSING))
    )
    (asserts! (entry-exists-check entry-id) ERR_RESOURCE_MISSING)
    (asserts! (is-eq (get current-owner vault-record) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len updated-name) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len updated-name) u65) ERR_SIZE_CONSTRAINT)
    (asserts! (> updated-worth u0) ERR_VALUE_BOUNDS)
    (asserts! (< updated-worth u1000000000) ERR_VALUE_BOUNDS)
    (asserts! (> (len updated-notes) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len updated-notes) u129) ERR_SIZE_CONSTRAINT)
    (asserts! (tag-collection-validation updated-tags) ERR_TAG_VALIDATION)

    (map-set registry-vault
      { entry-id: entry-id }
      (merge vault-record { 
        asset-name: updated-name, 
        asset-worth: updated-worth, 
        descriptive-notes: updated-notes, 
        category-tags: updated-tags 
      })
    )
    (ok true)
  )
)

(define-public (apply-quarantine-restriction 
  (entry-id uint) 
  (quarantine-justification (string-ascii 128))
  (severity-level uint)
  (restriction-duration uint)
)
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entry-id: entry-id }) ERR_RESOURCE_MISSING))
      (scheduled-release-block (+ block-height restriction-duration))
    )
    (asserts! (entry-exists-check entry-id) ERR_RESOURCE_MISSING)
    (asserts! (or 
      (is-eq (get current-owner vault-record) tx-sender)
      (is-eq tx-sender system-administrator)
    ) ERR_UNAUTHORIZED)
    (asserts! (> (len quarantine-justification) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len quarantine-justification) u129) ERR_SIZE_CONSTRAINT)
    (asserts! (> severity-level u0) ERR_VALUE_BOUNDS)
    (asserts! (<= severity-level u5) ERR_VALUE_BOUNDS)
    (asserts! (> restriction-duration u0) ERR_VALUE_BOUNDS)
    (asserts! (<= restriction-duration u525600) ERR_VALUE_BOUNDS)

    (asserts! (is-none (map-get? quarantine-records { entry-id: entry-id })) ERR_ALREADY_EXISTS)

    (map-insert quarantine-records
      { entry-id: entry-id }
      {
        quarantine-justification: quarantine-justification,
        enforcing-party: tx-sender,
        quarantine-block: block-height,
        severity-level: severity-level,
        manual-review-flag: (>= severity-level u3),
        scheduled-release-block: scheduled-release-block
      }
    )
    (ok true)
  )
)

(define-public (launch-multisig-workflow 
  (entry-id uint) 
  (action-description (string-ascii 32))
  (authorized-signers (list 5 principal))
  (required-approvals uint)
)
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entry-id: entry-id }) ERR_RESOURCE_MISSING))
      (request-id (+ (var-get collaborative-request-id) u1))
    )
    (asserts! (entry-exists-check entry-id) ERR_RESOURCE_MISSING)
    (asserts! (is-eq (get current-owner vault-record) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len action-description) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len action-description) u33) ERR_SIZE_CONSTRAINT)
    (asserts! (> required-approvals u0) ERR_VALUE_BOUNDS)
    (asserts! (<= required-approvals (len authorized-signers)) ERR_VALUE_BOUNDS)
    (asserts! (> (len authorized-signers) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (<= (len authorized-signers) u5) ERR_SIZE_CONSTRAINT)

    (map-insert pending-multisig-requests
      { request-id: request-id }
      {
        affected-entry: entry-id,
        action-description: action-description,
        request-originator: tx-sender,
        required-approvals: required-approvals,
        current-approvals: u0,
        authorized-signers: authorized-signers,
        request-block: block-height,
        execution-status: false
      }
    )

    (var-set collaborative-request-id request-id)
    (ok request-id)
  )
)

(define-public (authenticated-ownership-transfer 
  (entry-id uint) 
  (new-owner principal)
  (authentication-token (buff 65))
)
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entry-id: entry-id }) ERR_RESOURCE_MISSING))
      (sequence-number (+ (var-get transfer-history-counter) u1))
      (previous-owner (get current-owner vault-record))
    )
    (asserts! (entry-exists-check entry-id) ERR_RESOURCE_MISSING)
    (asserts! (is-eq previous-owner tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq previous-owner new-owner)) ERR_INVALID_PRINCIPAL)
    (asserts! (> (len authentication-token) u0) ERR_SIZE_CONSTRAINT)

    (map-insert transfer-lineage
      { entry-id: entry-id, sequence-number: sequence-number }
      {
        previous-owner: previous-owner,
        new-owner: new-owner,
        transfer-block: block-height,
        authentication-status: true
      }
    )

    (map-set registry-vault
      { entry-id: entry-id }
      (merge vault-record { current-owner: new-owner })
    )

    (map-set access-control-matrix
      { entry-id: entry-id, requesting-party: new-owner }
      { permission-status: true }
    )

    (var-set transfer-history-counter sequence-number)
    (ok sequence-number)
  )
)

(define-public (register-security-event 
  (entry-id uint) 
  (event-category (string-ascii 32)) 
  (validation-hash (buff 32))
)
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entry-id: entry-id }) ERR_RESOURCE_MISSING))
      (event-sequence (+ (var-get audit-trail-index) u1))
    )
    (asserts! (entry-exists-check entry-id) ERR_RESOURCE_MISSING)
    (asserts! (or 
      (is-eq (get current-owner vault-record) tx-sender)
      (is-eq tx-sender system-administrator)
    ) ERR_UNAUTHORIZED)
    (asserts! (> (len event-category) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len event-category) u33) ERR_SIZE_CONSTRAINT)

    (var-set audit-trail-index event-sequence)
    (ok event-sequence)
  )
)

(define-public (trigger-emergency-freeze (entry-id uint) (freeze-rationale (string-ascii 64)))
  (let
    (
      (vault-record (unwrap! (map-get? registry-vault { entry-id: entry-id }) ERR_RESOURCE_MISSING))
    )
    (asserts! (entry-exists-check entry-id) ERR_RESOURCE_MISSING)
    (asserts! (or 
      (is-eq (get current-owner vault-record) tx-sender)
      (is-eq tx-sender system-administrator)
    ) ERR_UNAUTHORIZED)
    (asserts! (> (len freeze-rationale) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len freeze-rationale) u65) ERR_SIZE_CONSTRAINT)

    (map-set registry-vault
      { entry-id: entry-id }
      (merge vault-record { 
        asset-worth: u0,
        descriptive-notes: (concat "FROZEN: " freeze-rationale)
      })
    )
    (ok true)
  )
)

