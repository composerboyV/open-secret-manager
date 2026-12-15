// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Post-quantum hybrid (`OSK2`: X25519 + ML-KEM-768) recipient keys,
//! `RegisterPqKey`, `RotateKey`, anti-downgrade validation, and frozen
//! control-plane wire vectors (`fixtures/pq.json`).

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::SigningKey;
use openraft::{CommittedLeaderId, EntryPayload, LogId, Membership};
use osm_vault_sync::{
    open_epoch_key_hybrid, seal_epoch_key, seal_epoch_key_hybrid, EpochKeyEnvelope,
    RecipientKeyPair, VaultId, PQ_RECIPIENT_PUBLIC_KEY_LEN,
};
use serde_json::{json, Value};

use super::{
    check, epoch_key,
    fixtures::{counting, differences, folder, hex, round_trip},
    Cluster, VAULT,
};
use crate::{
    device_id_from_bytes, ControlEntry, ControlRequest, ControlState, CrashPlan, DeviceId,
    DeviceNode, KeySigner, MembershipChange, Outcome, Rejection, Rotation, SignedRequest,
};

fn recipient(device: DeviceId) -> RecipientKeyPair {
    RecipientKeyPair::from_secret(&[device as u8 + 50; 32])
}

fn pq_node(cluster: &Cluster, device: DeviceId) -> DeviceNode {
    let pair = recipient(device);
    DeviceNode {
        public_key: cluster.keys[&device].verifying_key().to_bytes(),
        transport_pin: [device as u8; 32],
        recipient_key: pair.classical_public().as_bytes(),
        pq_recipient_key: Some(pair.pq_public().as_bytes().to_vec()),
    }
}

fn osk2_envelope(cluster: &Cluster, device: DeviceId, epoch: u64) -> Vec<u8> {
    let pair = recipient(device);
    seal_epoch_key_hybrid(
        VaultId(VAULT),
        epoch,
        osm_vault_sync::DeviceId(cluster.keys[&device].verifying_key().to_bytes()),
        pair.classical_public(),
        pair.pq_public(),
        &epoch_key(epoch),
    )
    .unwrap()
    .to_bytes()
}

fn osk1_envelope(cluster: &Cluster, device: DeviceId, epoch: u64) -> Vec<u8> {
    let pair = recipient(device);
    seal_epoch_key(
        VaultId(VAULT),
        epoch,
        osm_vault_sync::DeviceId(cluster.keys[&device].verifying_key().to_bytes()),
        pair.classical_public(),
        &epoch_key(epoch),
    )
    .unwrap()
    .to_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pq_key_registration_enrollment_rotation_removal_and_restart_round_trip() {
    let mut cluster = Cluster::new(3);
    cluster.start_all(CrashPlan::default()).await;
    cluster.bootstrap(&[1]).await;

    // 1. Founder registers its ML-KEM-768 recipient key via signed RegisterPqKey.
    let reg1 = cluster.request(
        1,
        10,
        ControlRequest::RegisterPqKey {
            pq_recipient_key: recipient(1).pq_public().as_bytes().to_vec(),
        },
    );
    assert_eq!(
        cluster.running[&1].submit(reg1.clone()).await.unwrap(),
        Outcome::Accepted
    );
    // Retrying the same RegisterPqKey is idempotent; replacing it is refused.
    assert!(cluster.running[&1]
        .submit(reg1)
        .await
        .unwrap()
        .is_accepted());
    let replace = cluster.request(
        1,
        11,
        ControlRequest::RegisterPqKey {
            pq_recipient_key: recipient(2).pq_public().as_bytes().to_vec(),
        },
    );
    assert!(matches!(
        cluster.running[&1].submit(replace).await.unwrap(),
        Outcome::Rejected(Rejection::InvalidChange(_))
    ));
    let state1 = cluster.running[&1].state();
    assert_eq!(
        state1
            .enrolled_node(1)
            .and_then(|n| n.pq_recipient_key.as_deref()),
        Some(recipient(1).pq_public().as_bytes().as_slice())
    );
    assert!(state1.pq_key_request(1).is_some());

    // 2. Enroll device 2 (voting) carrying its ML-KEM-768 key directly.
    let enroll2 = cluster.request(
        1,
        12,
        ControlRequest::ProposeChange(MembershipChange::Enroll {
            device: 2,
            node: pq_node(&cluster, 2),
            votes: true,
        }),
    );
    assert_eq!(
        cluster.running[&1].submit(enroll2).await.unwrap(),
        Outcome::Accepted
    );
    cluster.settle(&[1, 2], &[1, 2]).await;

    // Anti-downgrade: classical OSK1 grant for PQ-enrolled device 2 is refused.
    let leader = cluster.leader().await;
    let classical_grant = cluster.request(
        leader,
        13,
        ControlRequest::GrantKeys {
            device: 2,
            envelopes: vec![osk1_envelope(&cluster, 2, 1)],
        },
    );
    assert!(matches!(
        cluster.running[&leader]
            .submit(classical_grant)
            .await
            .unwrap(),
        Outcome::Rejected(Rejection::InvalidChange(reason))
            if reason.contains("hybrid post-quantum")
    ));

    // Hybrid OSK2 grant for epoch 1 succeeds.
    let pq_grant = cluster.request(
        leader,
        14,
        ControlRequest::GrantKeys {
            device: 2,
            envelopes: vec![osk2_envelope(&cluster, 2, 1)],
        },
    );
    assert_eq!(
        cluster.running[&leader].submit(pq_grant).await.unwrap(),
        Outcome::Accepted
    );
    cluster
        .until(&[1, 2], "device 2 holds OSK2 epoch 1", |state| {
            state.missing_epochs(2).is_empty()
                && state
                    .envelopes
                    .get(&2)
                    .and_then(|m| m.get(&1))
                    .is_some_and(|env| {
                        EpochKeyEnvelope::from_bytes(env).is_ok_and(|e| e.is_hybrid_pq())
                    })
        })
        .await;

    // 3. Membership-preserving key rotation to epoch 2 using OSK2 envelopes.
    let leader = cluster.leader().await;
    let rotate2 = cluster.request(
        leader,
        15,
        ControlRequest::RotateKey {
            rotation: Rotation {
                epoch: 2,
                check: check(2),
                envelopes: vec![
                    (1, osk2_envelope(&cluster, 1, 2)),
                    (2, osk2_envelope(&cluster, 2, 2)),
                ],
            },
        },
    );
    assert_eq!(
        cluster.running[&leader].submit(rotate2).await.unwrap(),
        Outcome::Accepted
    );
    cluster
        .until(&[1, 2], "epoch 2 rotated", |state| state.epoch == 2)
        .await;

    // 4. Enroll device 3 without a vote (carrying ML-KEM-768 key), grant epochs
    // 1 and 2 as OSK2, then remove device 3 into epoch 3 with OSK2 envelopes.
    let leader = cluster.leader().await;
    let enroll3 = cluster.request(
        leader,
        16,
        ControlRequest::ProposeChange(MembershipChange::Enroll {
            device: 3,
            node: pq_node(&cluster, 3),
            votes: false,
        }),
    );
    assert_eq!(
        cluster.running[&leader].submit(enroll3).await.unwrap(),
        Outcome::Accepted
    );
    cluster
        .until(&[1, 2, 3], "device 3 enrolled without vote", |state| {
            state.pending.is_none() && state.is_settled_member(3)
        })
        .await;
    let leader = cluster.leader().await;
    let grant3 = cluster.request(
        leader,
        17,
        ControlRequest::GrantKeys {
            device: 3,
            envelopes: vec![osk2_envelope(&cluster, 3, 1), osk2_envelope(&cluster, 3, 2)],
        },
    );
    assert_eq!(
        cluster.running[&leader].submit(grant3).await.unwrap(),
        Outcome::Accepted
    );
    cluster
        .until(&[1, 2, 3], "device 3 holds epochs 1 and 2", |state| {
            state.missing_epochs(3).is_empty()
        })
        .await;

    let leader = cluster.leader().await;
    let remove3 = cluster.request(
        leader,
        18,
        ControlRequest::ProposeChange(MembershipChange::Remove {
            device: 3,
            rotation: Rotation {
                epoch: 3,
                check: check(3),
                envelopes: vec![
                    (1, osk2_envelope(&cluster, 1, 3)),
                    (2, osk2_envelope(&cluster, 2, 3)),
                ],
            },
        }),
    );
    assert_eq!(
        cluster.running[&leader].submit(remove3).await.unwrap(),
        Outcome::Accepted
    );
    cluster
        .until(&[1, 2], "device 3 removed into epoch 3", |state| {
            state.pending.is_none() && state.epoch == 3 && state.removed.contains_key(&3)
        })
        .await;

    // 5. Crash and restart both remaining voters: log replay restores
    // pq_key_requests, rotation_requests, and every OSK2 envelope opens.
    cluster.crash(1).await;
    cluster.crash(2).await;
    cluster.start(1, CrashPlan::default()).await;
    cluster.start(2, CrashPlan::default()).await;
    for device in [1, 2] {
        let state = cluster.running[&device].state();
        assert_eq!(state.epoch, 3);
        assert!(state.pq_key_request(1).is_some());
        assert!(state.rotation_request(2).is_some());
        assert!(state.removal_request(3).is_some());
        for epoch in [2, 3] {
            let env = EpochKeyEnvelope::from_bytes(&state.envelopes[&device][&epoch]).unwrap();
            assert!(env.is_hybrid_pq());
            let key = open_epoch_key_hybrid(
                &env,
                VaultId(VAULT),
                epoch,
                osm_vault_sync::DeviceId(cluster.keys[&device].verifying_key().to_bytes()),
                &recipient(device),
            )
            .unwrap();
            assert_eq!(*key, epoch_key(epoch));
        }
    }
}

#[test]
fn unsigned_pq_keys_invalid_fips203_keys_and_downgrades_are_rejected() {
    let cluster = Cluster::new(3);
    let mut index = 0_u64;
    let mut apply = |state: &mut ControlState, payload| {
        index += 1;
        state.apply(LogId::new(CommittedLeaderId::new(1, 1), index), &payload)
    };

    // Unsigned pq_recipient_key in initial Raft membership is rejected at Genesis.
    let mut bad_init = ControlState::new(VAULT);
    apply(
        &mut bad_init,
        EntryPayload::Membership(Membership::new(
            vec![BTreeSet::from([1])],
            BTreeMap::from([(1, pq_node(&cluster, 1))]),
        )),
    );
    let genesis = cluster.request(
        1,
        0,
        ControlRequest::Genesis {
            epoch: 1,
            checks: vec![check(1)],
            authors: Vec::new(),
        },
    );
    assert!(matches!(
        apply(&mut bad_init, EntryPayload::Normal(ControlEntry::Request(genesis.clone()))),
        Outcome::Rejected(Rejection::InvalidChange(reason))
            if reason.contains("signed request")
    ));

    // Normal genesis without unsigned pq_recipient_key succeeds.
    let mut state = ControlState::new(VAULT);
    apply(
        &mut state,
        EntryPayload::Membership(Membership::new(
            vec![BTreeSet::from([1])],
            BTreeMap::from([(1, cluster.node_info(1))]),
        )),
    );
    assert_eq!(
        apply(
            &mut state,
            EntryPayload::Normal(ControlEntry::Request(genesis))
        ),
        Outcome::Accepted
    );
    let classical_authority = state.authority_digest(99);

    // Invalid FIPS 203 ML-KEM-768 keys (wrong length, invalid modulus) are rejected
    // in both RegisterPqKey and Enroll.
    for bad_key in [vec![0u8; 32], vec![0xffu8; PQ_RECIPIENT_PUBLIC_KEY_LEN]] {
        let bad_reg = cluster.request(
            1,
            1,
            ControlRequest::RegisterPqKey {
                pq_recipient_key: bad_key.clone(),
            },
        );
        assert!(matches!(
            apply(
                &mut state,
                EntryPayload::Normal(ControlEntry::Request(bad_reg))
            ),
            Outcome::Rejected(Rejection::InvalidChange(_))
        ));
        let mut bad_node = cluster.node_info(2);
        bad_node.pq_recipient_key = Some(bad_key);
        let bad_enroll = cluster.request(
            1,
            2,
            ControlRequest::ProposeChange(MembershipChange::Enroll {
                device: 2,
                node: bad_node,
                votes: true,
            }),
        );
        assert!(matches!(
            apply(
                &mut state,
                EntryPayload::Normal(ControlEntry::Request(bad_enroll))
            ),
            Outcome::Rejected(Rejection::InvalidChange(_))
        ));
    }

    // OSK2 envelope for a classical-only device (before RegisterPqKey) is refused.
    let premature_osk2 = cluster.request(
        1,
        3,
        ControlRequest::RotateKey {
            rotation: Rotation {
                epoch: 2,
                check: check(2),
                envelopes: vec![(1, osk2_envelope(&cluster, 1, 2))],
            },
        },
    );
    assert!(matches!(
        apply(&mut state, EntryPayload::Normal(ControlEntry::Request(premature_osk2))),
        Outcome::Rejected(Rejection::InvalidChange(reason))
            if reason.contains("without a post-quantum key")
    ));

    // Register founder's valid PQ key: authority_digest now commits to it.
    let good_reg = cluster.request(
        1,
        4,
        ControlRequest::RegisterPqKey {
            pq_recipient_key: recipient(1).pq_public().as_bytes().to_vec(),
        },
    );
    assert_eq!(
        apply(
            &mut state,
            EntryPayload::Normal(ControlEntry::Request(good_reg))
        ),
        Outcome::Accepted
    );
    assert_ne!(state.authority_digest(99), classical_authority);

    // OSK2 envelope sealed to the wrong ML-KEM-768 key is rejected.
    let wrong_pq_env = seal_epoch_key_hybrid(
        VaultId(VAULT),
        2,
        osm_vault_sync::DeviceId(cluster.keys[&1].verifying_key().to_bytes()),
        recipient(1).classical_public(),
        recipient(2).pq_public(),
        &epoch_key(2),
    )
    .unwrap()
    .to_bytes();
    let bad_rotate = cluster.request(
        1,
        5,
        ControlRequest::RotateKey {
            rotation: Rotation {
                epoch: 2,
                check: check(2),
                envelopes: vec![(1, wrong_pq_env)],
            },
        },
    );
    assert!(matches!(
        apply(&mut state, EntryPayload::Normal(ControlEntry::Request(bad_rotate))),
        Outcome::Rejected(Rejection::InvalidChange(reason))
            if reason.contains("hybrid post-quantum")
    ));

    // RotateKey while a membership change is pending is rejected with ChangeInProgress.
    let enroll2 = cluster.request(
        1,
        6,
        ControlRequest::ProposeChange(MembershipChange::Enroll {
            device: 2,
            node: pq_node(&cluster, 2),
            votes: true,
        }),
    );
    assert_eq!(
        apply(
            &mut state,
            EntryPayload::Normal(ControlEntry::Request(enroll2))
        ),
        Outcome::Accepted
    );
    let rotate_while_pending = cluster.request(
        1,
        7,
        ControlRequest::RotateKey {
            rotation: Rotation {
                epoch: 2,
                check: check(2),
                envelopes: vec![(1, osk2_envelope(&cluster, 1, 2))],
            },
        },
    );
    assert_eq!(
        apply(
            &mut state,
            EntryPayload::Normal(ControlEntry::Request(rotate_while_pending))
        ),
        Outcome::Rejected(Rejection::ChangeInProgress)
    );
}

fn vectors() -> Value {
    let vault_id = counting(0x10);
    let device = device_id_from_bytes(counting(0xf0));
    let other = device_id_from_bytes(counting(0x40));
    let signer = KeySigner {
        device,
        key: SigningKey::from_bytes(&counting(0x60)),
    };
    let pq_key = RecipientKeyPair::from_secret(&counting(0x30))
        .pq_public()
        .as_bytes()
        .to_vec();
    let node = DeviceNode {
        public_key: counting(0x01),
        transport_pin: counting(0x21),
        recipient_key: counting(0x41),
        pq_recipient_key: Some(pq_key.clone()),
    };
    let enroll_voting = SignedRequest::sign(
        &vault_id,
        [8; 16],
        signer.device,
        ControlRequest::ProposeChange(MembershipChange::Enroll {
            device: other,
            node: node.clone(),
            votes: true,
        }),
        &signer,
    );
    let enroll_without_vote = SignedRequest::sign(
        &vault_id,
        [9; 16],
        signer.device,
        ControlRequest::ProposeChange(MembershipChange::Enroll {
            device: other,
            node: node.clone(),
            votes: false,
        }),
        &signer,
    );
    let register_pq_key = SignedRequest::sign(
        &vault_id,
        [10; 16],
        signer.device,
        ControlRequest::RegisterPqKey {
            pq_recipient_key: pq_key.clone(),
        },
        &signer,
    );
    let rotate_key = SignedRequest::sign(
        &vault_id,
        [11; 16],
        signer.device,
        ControlRequest::RotateKey {
            rotation: Rotation {
                epoch: 2,
                check: counting(0x90),
                envelopes: vec![(device, vec![0x4f, 0x53, 0x4b, 0x32, 0x01])],
            },
        },
        &signer,
    );
    let verify_key = signer.key.verifying_key().to_bytes();
    for signed in [
        &enroll_voting,
        &enroll_without_vote,
        &register_pq_key,
        &rotate_key,
    ] {
        assert!(signed.verify(&vault_id, &verify_key));
    }
    let entry = |signed: &SignedRequest| {
        json!({
            "signed_message": hex(&signed.signed_message(&vault_id)),
            "signature": hex(&signed.signature),
            "as_log_entry": serde_json::to_string(&ControlEntry::Request(signed.clone())).unwrap(),
        })
    };
    json!({
        "about": "Post-quantum control-plane requests added for OSK2 (ML-KEM-768 + X25519): Enroll with pq_recipient_key uses tag 7 (voting) or 8 (without a vote); RegisterPqKey uses tag 9; RotateKey uses tag 10. Classical Enroll without pq_recipient_key stays on tags 2 and 6.",
        "pq_recipient_key": hex(&pq_key),
        "device_node_with_pq": serde_json::to_string(&node).unwrap(),
        "enroll_voting_pq": entry(&enroll_voting),
        "enroll_without_vote_pq": entry(&enroll_without_vote),
        "register_pq_key": entry(&register_pq_key),
        "rotate_key": entry(&rotate_key),
    })
}

#[test]
fn pq_control_requests_are_signed_and_stored_as_frozen() {
    let path = folder().join("pq.json");
    let made = vectors();
    if !path.exists() && std::env::var_os("OSM_WRITE_NEW_FIXTURES").is_some() {
        std::fs::write(&path, serde_json::to_string_pretty(&made).unwrap() + "\n").unwrap();
    }
    let frozen: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let mut found = Vec::new();
    differences("pq", &frozen, &made, &mut found);
    assert!(found.is_empty(), "no longer as frozen: {found:#?}");

    for name in [
        "enroll_voting_pq",
        "enroll_without_vote_pq",
        "register_pq_key",
        "rotate_key",
    ] {
        let stored = frozen[name]["as_log_entry"].as_str().unwrap();
        let ControlEntry::Request(request) = round_trip::<ControlEntry>(stored) else {
            panic!("not a request: {name}");
        };
        assert_eq!(
            hex(&request.signed_message(&counting(0x10))),
            frozen[name]["signed_message"]
        );
    }
    let node: DeviceNode = round_trip(frozen["device_node_with_pq"].as_str().unwrap());
    assert_eq!(
        node.pq_recipient_key.as_ref().map(Vec::len),
        Some(PQ_RECIPIENT_PUBLIC_KEY_LEN)
    );
}
