// Test-only deterministic R2 mining-template golden; uses the production node selector.
mod r2_template_accounting {
    use crate as gensye_chain;
    include!("../../../tests/support/r2_accounting.rs");
}

struct R2FixedRng;
impl fips204::RngCore for R2FixedRng {
    fn next_u32(&mut self) -> u32 {
        0
    }
    fn next_u64(&mut self) -> u64 {
        0
    }
    fn fill_bytes(&mut self, d: &mut [u8]) {
        d.fill(0);
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), fips204::RngError> {
        self.fill_bytes(d);
        Ok(())
    }
}
impl fips204::CryptoRng for R2FixedRng {}

#[test]
fn r2_pq_template_selection_matches_fixed_golden() {
    use crate::{
        HybridUnlockingData, OutPoint, PROTOCOL_VERSION, PqAlgorithm, PqKeyPair, PqUnlockingData,
        TxInput, TxOutput, UnlockingData,
    };
    use fips204::{
        ml_dsa_65,
        traits::{KeyGen, SerDes, Signer},
    };
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
    runtime().block_on(async {
        let mut p=NetworkParams::post_quantum_devnet();
        p.pow_limit=Hash256::from_bytes([0xff;32]);
        assert_eq!((p.max_post_quantum_inputs,p.max_post_quantum_inputs_per_block),(8,16));
        let node=start_fast_validation_node_with_params(p.clone(),DevnetPolicy::for_network(&p),None,15251).await;
        let key=KeyPair::from_secret_bytes([0x41;32]).unwrap();
        let classical=PublicKeyHash::from_compressed_public_key(&key.public_key_bytes());
        node.mine(2,classical).await.unwrap();
        let funding={let state=node.inner.state.lock().await; state.chain.blocks()[1].transactions[0].clone()};
        let (pk,sk)=ml_dsa_65::KG::keygen_from_seed(&[7;32]);
        let pq=PqKeyPair::from_secret_bytes(sk.clone().into_bytes()).unwrap(); assert_eq!(pk.into_bytes(),pq.public_key_bytes());
        let pq_recipient=PqOutputCondition::pq_only(&pq).recipient();
        let hybrid_recipient=PqOutputCondition::Hybrid{algorithm:PqAlgorithm::MlDsa65,public_key_commitment:pq.public_key_commitment(),classical_public_key_hash:*classical.as_bytes()}.recipient();
        let mut outputs=Vec::new();
        for _ in 0..14 {outputs.push(TxOutput{value:Amount::from_base_units(100_000),recipient:pq_recipient.clone()});}
        for _ in 0..2 {outputs.push(TxOutput{value:Amount::from_base_units(100_000),recipient:hybrid_recipient.clone()});}
        outputs.push(TxOutput{value:Amount::from_base_units(4_998_399_999),recipient:classical.as_bytes().to_vec()});
        let mut migration=Transaction{version:PROTOCOL_VERSION,inputs:vec![TxInput{previous_output:Some(OutPoint{txid:funding.txid(),output_index:0}),unlocking_data:vec![],sequence:u32::MAX}],outputs:outputs.clone(),lock_time:0};
        let digest=migration.signing_digest(0,&[funding.outputs[0].clone()],p.magic).unwrap();
        migration.inputs[0].unlocking_data=UnlockingData{signature:key.sign_digest(digest).unwrap(),public_key:key.public_key_bytes()}.encode();
        node.submit_transaction(migration.clone()).await.unwrap(); node.mine(1,classical).await.unwrap();
        let verifier=VerifyingKey::<MlDsa65>::decode(&EncodedVerifyingKey::<MlDsa65>::try_from(pq.public_key_bytes().as_slice()).unwrap());
        let mut candidates=Vec::new();
        for (index,previous) in outputs.iter().take(16).enumerate() {
            let fee=if index<14 {1000+index as u64} else {10_000 + (15 - index) as u64};
            let mut tx=Transaction{version:PROTOCOL_VERSION,inputs:vec![TxInput{previous_output:Some(OutPoint{txid:migration.txid(),output_index:index as u32}),unlocking_data:vec![],sequence:u32::MAX}],outputs:vec![TxOutput{value:Amount::from_base_units(100_000-fee),recipient:previous.recipient.clone()}],lock_time:0};
            let digest=tx.signing_digest(0,std::slice::from_ref(previous),p.magic).unwrap();
            let message=crate::post_quantum::pq_signing_message(p.magic,0,digest).unwrap();
            let signature=sk.try_sign_with_rng(&mut R2FixedRng,&message,b"GENSYE-PQ-TX-V1").unwrap();
            let enc=EncodedSignature::<MlDsa65>::try_from(signature.as_slice()).unwrap(); assert!(verifier.verify_with_context(&message,b"GENSYE-PQ-TX-V1",&Signature::<MlDsa65>::decode(&enc).unwrap()));
            tx.inputs[0].unlocking_data=if index<14 {PqUnlockingData{algorithm:PqAlgorithm::MlDsa65,public_key:pq.public_key_bytes(),signature}.encode()} else {HybridUnlockingData{algorithm:PqAlgorithm::MlDsa65,classical_signature:key.sign_digest(digest).unwrap(),classical_public_key:key.public_key_bytes(),pq_public_key:pq.public_key_bytes(),pq_signature:signature}.encode()};
            node.submit_transaction(tx.clone()).await.unwrap(); candidates.push(tx);
        }
        let before={let state=node.inner.state.lock().await; state.chain.utxos().clone()};
        let as_view=|u:&crate::UtxoSet| -> BTreeMap<OutPoint,(u64,Vec<u8>,bool,u64)> {u.iter().map(|(o,e)|(o.clone(),(e.output.value.as_base_units(),e.output.recipient.clone(),e.is_coinbase,e.block_height))).collect()};
        let initial=r2_template_accounting::utxo_commitment(&as_view(&before));
        let ordered={let state=node.inner.state.lock().await; state.mempool.ordered_transactions()};
        let expected_order=std::iter::once(14).chain(std::iter::once(15)).chain((0..14).rev()).collect::<Vec<_>>();
        assert_eq!(ordered.iter().map(Transaction::txid).collect::<Vec<_>>(),expected_order.iter().map(|i|candidates[*i].txid()).collect::<Vec<_>>());
        let template=node.mining_template(classical.as_bytes().to_vec()).await.unwrap();
        let selected=template.block.transactions.iter().skip(1).map(Transaction::txid).collect::<Vec<_>>();
        let expected_selected=expected_order[..14].iter().map(|i|candidates[*i].txid()).collect::<Vec<_>>();
        assert_eq!(selected,expected_selected); assert_eq!(template.fees.as_base_units(),32_091);
        assert_eq!(selected.len(),14); assert_eq!(2*2+12,16);
        let after_selection={let state=node.inner.state.lock().await; state.chain.utxos().clone()}; assert_eq!(before,after_selection);
        let (applied,fees)=before.transitioned_for_block(&template.block,&p).unwrap(); assert_eq!(fees.as_base_units(),32_091);
        let mut all=vec![template.block.transactions[0].clone()];all.extend(ordered.clone());
        let over=Block::new(template.block.header.height,template.block.header.previous_block_hash,template.block.header.timestamp,template.block.header.target,all);
        assert!(encode_block(&over).len() <= p.max_block_bytes); assert!(over.transactions.len() < p.max_block_transactions); assert!(matches!(before.transitioned_for_block(&over,&p),Err(crate::TransactionError::PostQuantumBlockInputLimit))); assert_eq!(before,after_selection);
        let post=r2_template_accounting::utxo_commitment(&as_view(&applied));
        let mut rows=String::new();
        for (position,index) in expected_order.iter().enumerate(){let tx=&candidates[*index];let input=tx.inputs[0].previous_output.as_ref().unwrap();let fee=100_000-tx.outputs[0].value.as_base_units();let suite=if *index<14{"ml-dsa-65"}else{"hybrid-ecdsa-ml-dsa-65"};let units=if *index<14{1}else{2};let decision=if position<14{"selected"}else{"deferred_budget"};
            rows.push_str(&format!("M1|{position}|{}|{decision}|{}:{}:100000|{}|||0|0|0|0|0|{initial}|pq-devnet-b1-t8-block16|4|{suite}|{units}|{fee}|{}:0:{}\n",tx.txid().to_hex(),input.txid.to_hex(),input.output_index,tx.outputs[0].value.as_base_units(),tx.txid().to_hex(),tx.outputs[0].value.as_base_units()));}
        let mut step=before.clone();
        for (position,index) in expected_order[..14].iter().enumerate() {
            let tx=&candidates[*index]; let input=tx.inputs[0].previous_output.as_ref().unwrap(); let value=tx.outputs[0].value.as_base_units(); let fee=100_000-value;
            assert_eq!(step.apply_transaction(tx,4,&p),Ok(Amount::from_base_units(fee)));
            let step_hash=r2_template_accounting::utxo_commitment(&as_view(&step));
            rows.push_str(&format!("M1_applied|{position}|{}|ok|{}:{}:100000|{value}|{}:{}:100000|{}:0:{value}|100000|{value}|{fee}|0|1|{step_hash}|pq-devnet-b1-t8-block16|4\n",tx.txid().to_hex(),input.txid.to_hex(),input.output_index,input.txid.to_hex(),input.output_index,tx.txid().to_hex()));
        }
        let mut expected_post=as_view(&step); let cb=&template.block.transactions[0]; expected_post.insert(OutPoint{txid:cb.txid(),output_index:0},(cb.outputs[0].value.as_base_units(),cb.outputs[0].recipient.clone(),true,4)); assert_eq!(expected_post,as_view(&applied));
        rows.push_str(&format!("M1_summary|{}|{}|16|32091|{}|{initial}|{post}|valid|over_budget_rejected\n",selected.iter().map(|v|v.to_hex()).collect::<Vec<_>>().join(","),expected_order[14..].iter().map(|i|candidates[*i].txid().to_hex()).collect::<Vec<_>>().join(","),template.block.hash().to_hex()));
        print!("{rows}");
        assert_eq!(rows,include_str!("../../../tests/fixtures/r2-pq-template-golden.tsv"));
        node.shutdown_and_wait().await;
    });
}
