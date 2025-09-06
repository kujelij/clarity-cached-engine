;; cached-engine
;; Features robust validation systems for asset properties including identity verification and attribute constraints

;; -----------------------------
;; Core System Parameters
;; -----------------------------
(define-constant NEXUS-OPERATOR tx-sender)

;; System response codes
(define-constant ERR-ASSET-NOT-FOUND (err u301))
(define-constant ERR-DUPLICATE-ASSET (err u302)) 
(define-constant ERR-OPERATOR-ONLY (err u307))
(define-constant ERR-INSUFFICIENT-PRIVILEGES (err u308))
(define-constant ERR-LABEL-VALIDATION-FAILED (err u303))
(define-constant ERR-SIZE-OUT-OF-BOUNDS (err u304))
(define-constant ERR-VERIFICATION-FAILED (err u305))
(define-constant ERR-TARGET-INVALID (err u306))

;; -----------------------------
;; Core Registry Infrastructure  
;; -----------------------------
(define-data-var total-assets uint u0)

;; Asset authorization tracking
(define-map authorization-matrix
  { asset-id: uint, authorized-party: principal }
  { granted: bool }
)

;; Main asset repository
(define-map asset-vault
  { asset-id: uint }
  {
    asset-label: (string-ascii 64),
    current-owner: principal,
    size-metric: uint,
    creation-height: uint,
    descriptive-text: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; -----------------------------
;; Internal Validation Systems
;; -----------------------------
(define-private (check-asset-presence (asset-id uint))
  (is-some (map-get? asset-vault { asset-id: asset-id }))
)

(define-private (confirm-ownership-rights (asset-id uint) (claimant principal))
  (match (map-get? asset-vault { asset-id: asset-id })
    asset-record (is-eq (get current-owner asset-record) claimant)
    false
  )
)

(define-private (validate-string-constraints (input (string-ascii 64)) (min-chars uint) (max-chars uint))
  (and 
    (>= (len input) min-chars)
    (<= (len input) max-chars)
  )
)

(define-private (increment-asset-counter)
  (let ((current-count (var-get total-assets)))
    (var-set total-assets (+ current-count u1))
    (ok current-count)
  )
)

(define-private (get-size-specification (asset-id uint))
  (default-to u0 
    (get size-metric 
      (map-get? asset-vault { asset-id: asset-id })
    )
  )
)

(define-private (validate-tag-format (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (verify-tag-collection (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter validate-tag-format tag-list)) (len tag-list))
  )
)

;; -----------------------------
;; External Interface Methods
;; -----------------------------
(define-public (create-vault-entry (asset-label (string-ascii 64)) (size-metric uint) (descriptive-text (string-ascii 128)) (classification-tags (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get total-assets) u1))
    )
    (asserts! (and (> (len asset-label) u0) (< (len asset-label) u65)) ERR-LABEL-VALIDATION-FAILED)
    (asserts! (and (> size-metric u0) (< size-metric u1000000000)) ERR-SIZE-OUT-OF-BOUNDS)
    (asserts! (and (> (len descriptive-text) u0) (< (len descriptive-text) u129)) ERR-LABEL-VALIDATION-FAILED)
    (asserts! (verify-tag-collection classification-tags) ERR-LABEL-VALIDATION-FAILED)

    (map-insert asset-vault
      { asset-id: next-id }
      {
        asset-label: asset-label,
        current-owner: tx-sender,
        size-metric: size-metric,
        creation-height: block-height,
        descriptive-text: descriptive-text,
        classification-tags: classification-tags
      }
    )

    (map-insert authorization-matrix
      { asset-id: next-id, authorized-party: tx-sender }
      { granted: true }
    )

    (var-set total-assets next-id)
    (ok next-id)
  )
)

(define-public (fetch-asset-description (asset-id uint))
  (let
    (
      (asset-record (unwrap! (map-get? asset-vault { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
    )
    (ok (get descriptive-text asset-record))
  )
)

(define-public (check-party-authorization (asset-id uint) (party principal))
  (let
    (
      (auth-record (map-get? authorization-matrix { asset-id: asset-id, authorized-party: party }))
    )
    (ok (is-some auth-record))
  )
)

(define-public (tally-classification-tags (asset-id uint))
  (let
    (
      (asset-record (unwrap! (map-get? asset-vault { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
    )
    (ok (len (get classification-tags asset-record)))
  )
)

(define-public (verify-label-compliance (asset-label (string-ascii 64)))
  (ok (and (> (len asset-label) u0) (<= (len asset-label) u64)))
)

(define-public (execute-ownership-transfer (asset-id uint) (recipient principal))
  (let
    (
      (asset-record (unwrap! (map-get? asset-vault { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
    )
    (asserts! (check-asset-presence asset-id) ERR-ASSET-NOT-FOUND)
    (asserts! (is-eq (get current-owner asset-record) tx-sender) ERR-VERIFICATION-FAILED)

    (map-set asset-vault
      { asset-id: asset-id }
      (merge asset-record { current-owner: recipient })
    )
    (ok true)
  )
)

(define-public (modify-asset-attributes (asset-id uint) (new-label (string-ascii 64)) (new-size uint) (new-description (string-ascii 128)) (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (asset-record (unwrap! (map-get? asset-vault { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
    )
    (asserts! (check-asset-presence asset-id) ERR-ASSET-NOT-FOUND)
    (asserts! (is-eq (get current-owner asset-record) tx-sender) ERR-VERIFICATION-FAILED)
    (asserts! (and (> (len new-label) u0) (< (len new-label) u65)) ERR-LABEL-VALIDATION-FAILED)
    (asserts! (and (> new-size u0) (< new-size u1000000000)) ERR-SIZE-OUT-OF-BOUNDS)
    (asserts! (and (> (len new-description) u0) (< (len new-description) u129)) ERR-LABEL-VALIDATION-FAILED)
    (asserts! (verify-tag-collection new-tags) ERR-LABEL-VALIDATION-FAILED)

    (map-set asset-vault
      { asset-id: asset-id }
      (merge asset-record { 
        asset-label: new-label, 
        size-metric: new-size, 
        descriptive-text: new-description, 
        classification-tags: new-tags 
      })
    )
    (ok true)
  )
)

(define-public (purge-vault-entry (asset-id uint))
  (let
    (
      (asset-record (unwrap! (map-get? asset-vault { asset-id: asset-id }) ERR-ASSET-NOT-FOUND))
    )
    (asserts! (check-asset-presence asset-id) ERR-ASSET-NOT-FOUND)
    (asserts! (is-eq (get current-owner asset-record) tx-sender) ERR-VERIFICATION-FAILED)

    (map-delete asset-vault { asset-id: asset-id })
    (ok true)
  )
)

