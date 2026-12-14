use mozaga_ledger::LedgerError;
use mozaga_ledger::smt::{NodeKey, SmtNode, SmtStore};
use redb::{ReadableTable, Table, TableDefinition};

pub(crate) const SMT: TableDefinition<&[u8], &[u8]> = TableDefinition::new("smt");

fn store_err(e: impl std::fmt::Display) -> LedgerError {
    LedgerError::Store(e.to_string())
}

fn read<T: ReadableTable<&'static [u8], &'static [u8]>>(
    t: &T,
    key: &NodeKey,
) -> Result<Option<SmtNode>, LedgerError> {
    match t.get(key.encode().as_slice()).map_err(store_err)? {
        None => Ok(None),
        Some(v) => SmtNode::decode(v.value())
            .map(Some)
            .ok_or_else(|| store_err("corrupt nullifier node")),
    }
}

/// Nullifier SMT in a write transaction; dropped if it aborts.
pub(crate) struct WriteSmt<'a, 'txn>(pub &'a mut Table<'txn, &'static [u8], &'static [u8]>);

impl SmtStore for WriteSmt<'_, '_> {
    fn get(&self, key: &NodeKey) -> Result<Option<SmtNode>, LedgerError> {
        read(self.0, key)
    }
    fn put(&mut self, key: NodeKey, node: SmtNode) -> Result<(), LedgerError> {
        self.0
            .insert(key.encode().as_slice(), node.encode().as_slice())
            .map_err(store_err)?;
        Ok(())
    }
    fn delete(&mut self, key: &NodeKey) -> Result<(), LedgerError> {
        self.0.remove(key.encode().as_slice()).map_err(store_err)?;
        Ok(())
    }
}

/// Read-only view for membership queries.
pub(crate) struct ReadSmt(pub redb::ReadOnlyTable<&'static [u8], &'static [u8]>);

impl SmtStore for ReadSmt {
    fn get(&self, key: &NodeKey) -> Result<Option<SmtNode>, LedgerError> {
        read(&self.0, key)
    }
    fn put(&mut self, _: NodeKey, _: SmtNode) -> Result<(), LedgerError> {
        Err(store_err("read-only nullifier view"))
    }
    fn delete(&mut self, _: &NodeKey) -> Result<(), LedgerError> {
        Err(store_err("read-only nullifier view"))
    }
}

/// Non-mutating copy-on-write overlay over `ReadSmt` for extracting
/// `BlockStateAir` `SmtInsertWitness` batches without writing to redb.
pub(crate) struct OverlaySmt<'a> {
    base: &'a ReadSmt,
    diff: std::collections::HashMap<NodeKey, Option<SmtNode>>,
}

impl<'a> OverlaySmt<'a> {
    pub(crate) fn new(base: &'a ReadSmt) -> Self {
        Self {
            base,
            diff: std::collections::HashMap::new(),
        }
    }
}

impl SmtStore for OverlaySmt<'_> {
    fn get(&self, key: &NodeKey) -> Result<Option<SmtNode>, LedgerError> {
        if let Some(v) = self.diff.get(key) {
            return Ok(*v);
        }
        self.base.get(key)
    }

    fn put(&mut self, key: NodeKey, node: SmtNode) -> Result<(), LedgerError> {
        self.diff.insert(key, Some(node));
        Ok(())
    }

    fn delete(&mut self, key: &NodeKey) -> Result<(), LedgerError> {
        self.diff.insert(*key, None);
        Ok(())
    }
}
