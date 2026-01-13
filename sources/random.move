module zaif_addr::random {

    use supra_addr::deposit::{SupraVRFPermit, Self};
    use supra_addr::supra_vrf;
    use aptos_std::table::{Self, Table};
    use std::string;
    use std::option::{Option, Self};
    use std::vector;
    use std::signer;

    const ADMIN_ADDR: address = @zaif_addr;

    /// Only Admin can call this function
    const E_NOT_ADMIN: u64 = 1;
    /// Invalid Min/Max Range
    const E_INVALID_RANGE: u64 = 2;

    struct ModuleIdentifier has store {}

    struct PermitCap has key {
        permit_cap: SupraVRFPermit<ModuleIdentifier>
    }

    struct RngData has store, drop {
        min: u64,
        max: u64,
        result: Option<u64>
    }

    struct RngTable has key, store { 
        requests: Table<u64, RngData>
    }

    fun init_module(owner: &signer) {
        let permit = deposit::init_vrf_module<ModuleIdentifier>(owner);
        move_to(owner, PermitCap { permit_cap: permit });
    }

    entry fun init_rng_table(owner: &signer){
        assert!(signer::address_of(owner) == ADMIN_ADDR, E_NOT_ADMIN);
        move_to(owner, RngTable { requests: table::new() });
    }

    public entry fun get_random_number(min_range: u64, max_range: u64) acquires RngTable, PermitCap {
        assert!(min_range < max_range, E_INVALID_RANGE);
        let permit = borrow_global<PermitCap>(ADMIN_ADDR);
        let callback_function = string::utf8(b"callback");

        let nonce =
            supra_vrf::rng_request_v2(
                &permit.permit_cap,
                callback_function,
                1,
                0,
                1
            );

        let rng_table = borrow_global_mut<RngTable>(ADMIN_ADDR);

        table::add(
            &mut rng_table.requests,
            nonce,
            RngData { min: min_range, max: max_range, result: option::none() }
        );
    }

    public entry fun callback(
        nonce: u64,
        message: vector<u8>,
        signature: vector<u8>,
        caller: address,
        rng_count: u8,
        client_seed: u64
    ) acquires RngTable {
        let values =
            supra_vrf::verify_callback(
                nonce,
                message,
                signature,
                caller,
                rng_count,
                client_seed
            );


        let store = borrow_global_mut<RngTable>(ADMIN_ADDR);
        let req = table::borrow_mut(&mut store.requests, nonce);

        let raw_u256 = *vector::borrow(&values, 0);
        let range = req.max - req.min + 1;
        
        let final = req.min + ((raw_u256 % (range as u256)) as u64);

        req.result = option::some(final);
    }

    #[view]
    public fun get_random(nonce: u64): Option<u64> acquires RngTable {
        let store = borrow_global<RngTable>(ADMIN_ADDR);
        if (table::contains(&store.requests, nonce)) {
            table::borrow(&store.requests, nonce).result
        } else {
            option::none()          
        }
    }
}

