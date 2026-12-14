//! Metal GPU backend for batch Zaga hashing (macOS).
//!
//! Tested against the CPU path, and GPU-found blocks are re-checked on the CPU.
//! The CPU path is the consensus reference; the GPU only speeds up mining.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::Arc;

use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2_foundation::NSString;
use objc2_metal::{
    MTLBuffer, MTLCommandBuffer, MTLCommandEncoder, MTLCommandQueue, MTLComputeCommandEncoder,
    MTLComputePipelineState, MTLCreateSystemDefaultDevice, MTLDevice, MTLLibrary,
    MTLResourceOptions, MTLSize,
};

use crate::{Cache, Dataset, Digest, ITEM_BYTES, ZagaError};

const KERNEL_SOURCE: &str = include_str!("zaga_kernel.metal");
const KERNEL_NAME: &str = "zaga_hash_batch";

#[repr(C)]
#[derive(Clone, Copy)]
struct ZagaParams {
    dataset_items: u64,
    cache_items: u64,
    scratch_lines: u64,
    vm_rounds: u32,
    input_length: u32,
    dataset_parents: u32,
    cache_mode: u32,
}

/// Compiled pipeline with the dataset (or cache) in GPU-visible memory.
pub struct MetalHasher {
    device: Retained<ProtocolObject<dyn MTLDevice>>,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
    pipeline: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
    data: Retained<ProtocolObject<dyn MTLBuffer>>,
    config_id: Retained<ProtocolObject<dyn MTLBuffer>>,
    seed_id: Retained<ProtocolObject<dyn MTLBuffer>>,
    cache: Arc<Cache>,
    cache_mode: bool,
}

impl core::fmt::Debug for MetalHasher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "MetalHasher({}, cache_mode = {})",
            self.device_name(),
            self.cache_mode
        )
    }
}

fn err(msg: impl Into<String>) -> ZagaError {
    ZagaError::Metal(msg.into())
}

fn new_buffer(
    device: &ProtocolObject<dyn MTLDevice>,
    bytes: &[u8],
) -> Result<Retained<ProtocolObject<dyn MTLBuffer>>, ZagaError> {
    let ptr =
        NonNull::new(bytes.as_ptr() as *mut c_void).ok_or_else(|| err("null buffer source"))?;
    // SAFETY: `ptr` is valid for `bytes.len()` bytes; Metal copies them before return.
    unsafe {
        device.newBufferWithBytes_length_options(
            ptr,
            bytes.len(),
            MTLResourceOptions::StorageModeShared,
        )
    }
    .ok_or_else(|| err("buffer allocation failed"))
}

impl MetalHasher {
    /// Full-dataset mode (mining).
    pub fn with_dataset(cache: Arc<Cache>, dataset: &Dataset) -> Result<Self, ZagaError> {
        if !dataset.matches(&cache) {
            return Err(ZagaError::DatasetMismatch);
        }
        Self::build(cache.clone(), dataset.raw(), false)
    }

    /// Cache-only mode: GPU derives dataset items.
    pub fn cache_only(cache: Arc<Cache>) -> Result<Self, ZagaError> {
        let c = cache.clone();
        Self::build(cache, c.raw(), true)
    }

    fn build(cache: Arc<Cache>, data: &[u8], cache_mode: bool) -> Result<Self, ZagaError> {
        let device = MTLCreateSystemDefaultDevice().ok_or_else(|| err("no Metal device"))?;
        let source = NSString::from_str(KERNEL_SOURCE);
        let library = device
            .newLibraryWithSource_options_error(&source, None)
            .map_err(|e| err(format!("kernel compilation failed: {e}")))?;
        let function = library
            .newFunctionWithName(&NSString::from_str(KERNEL_NAME))
            .ok_or_else(|| err("kernel function missing"))?;
        let pipeline = device
            .newComputePipelineStateWithFunction_error(&function)
            .map_err(|e| err(format!("pipeline creation failed: {e}")))?;
        let queue = device
            .newCommandQueue()
            .ok_or_else(|| err("no command queue"))?;
        let data = new_buffer(&device, data)?;
        let config_id = new_buffer(&device, cache.config_id())?;
        let seed_id = new_buffer(&device, cache.seed_id())?;
        Ok(Self {
            device,
            queue,
            pipeline,
            data,
            config_id,
            seed_id,
            cache,
            cache_mode,
        })
    }

    pub fn device_name(&self) -> String {
        self.device.name().to_string()
    }

    /// Hashes `input` with each nonce, in one GPU dispatch.
    pub fn hash_batch(&self, input: &[u8], nonces: &[u64]) -> Result<Vec<Digest>, ZagaError> {
        let config = self.cache.config();
        if input.len() as u64 > u64::from(config.max_input_bytes) {
            return Err(ZagaError::InputTooLarge);
        }
        if nonces.is_empty() {
            return Ok(Vec::new());
        }
        let count = nonces.len();
        let scratch_total = (config.scratchpad_bytes as usize)
            .checked_mul(count)
            .ok_or_else(|| err("scratchpad batch overflow"))?;
        let padded_input: Vec<u8> = if input.is_empty() {
            vec![0u8]
        } else {
            input.to_vec()
        };
        let input_buf = new_buffer(&self.device, &padded_input)?;
        let nonce_bytes: Vec<u8> = nonces.iter().flat_map(|n| n.to_ne_bytes()).collect();
        let nonce_buf = new_buffer(&self.device, &nonce_bytes)?;
        let scratch_buf = self
            .device
            .newBufferWithLength_options(scratch_total, MTLResourceOptions::StorageModePrivate)
            .ok_or_else(|| err("scratchpad allocation failed"))?;
        let out_buf = self
            .device
            .newBufferWithLength_options(count * ITEM_BYTES, MTLResourceOptions::StorageModeShared)
            .ok_or_else(|| err("output allocation failed"))?;
        let params = ZagaParams {
            dataset_items: config.dataset_items(),
            cache_items: config.cache_items(),
            scratch_lines: config.scratchpad_lines(),
            vm_rounds: config.vm_rounds,
            input_length: input.len() as u32,
            dataset_parents: config.dataset_parents,
            cache_mode: u32::from(self.cache_mode),
        };

        let cmd = self
            .queue
            .commandBuffer()
            .ok_or_else(|| err("no command buffer"))?;
        let enc = cmd
            .computeCommandEncoder()
            .ok_or_else(|| err("no compute encoder"))?;
        enc.setComputePipelineState(&self.pipeline);
        let params_ptr = NonNull::from(&params).cast::<c_void>();
        // SAFETY: buffers outlive the command buffer (we wait below), and
        // `setBytes` copies `params` before returning.
        unsafe {
            enc.setBuffer_offset_atIndex(Some(&self.data), 0, 0);
            enc.setBuffer_offset_atIndex(Some(&self.config_id), 0, 1);
            enc.setBuffer_offset_atIndex(Some(&self.seed_id), 0, 2);
            enc.setBuffer_offset_atIndex(Some(&input_buf), 0, 3);
            enc.setBuffer_offset_atIndex(Some(&nonce_buf), 0, 4);
            enc.setBuffer_offset_atIndex(Some(&scratch_buf), 0, 5);
            enc.setBuffer_offset_atIndex(Some(&out_buf), 0, 6);
            enc.setBytes_length_atIndex(params_ptr, core::mem::size_of::<ZagaParams>(), 7);
        }
        let width = self
            .pipeline
            .maxTotalThreadsPerThreadgroup()
            .min(count)
            .max(1);
        enc.dispatchThreads_threadsPerThreadgroup(
            MTLSize {
                width: count,
                height: 1,
                depth: 1,
            },
            MTLSize {
                width,
                height: 1,
                depth: 1,
            },
        );
        enc.endEncoding();
        cmd.commit();
        cmd.waitUntilCompleted();
        if let Some(e) = cmd.error() {
            return Err(err(format!("GPU execution failed: {e}")));
        }

        // SAFETY: the kernel has finished writing `count * 64` bytes and the GPU no
        // longer touches the buffer.
        let out = unsafe {
            core::slice::from_raw_parts(
                out_buf.contents().as_ptr() as *const u8,
                count * ITEM_BYTES,
            )
        };
        Ok(out
            .chunks_exact(ITEM_BYTES)
            .map(|c| {
                let mut d = [0u8; ITEM_BYTES];
                d.copy_from_slice(c);
                d
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Engine, NeverCancel};

    #[test]
    fn gpu_matches_cpu() -> Result<(), ZagaError> {
        let cache = Arc::new(Cache::new(Config::TEST, b"metal-check", &NeverCancel)?);
        let cpu = Engine::new(cache.clone(), None)?;
        let nonces: Vec<u64> = vec![0, 1, 2, 0xdead_beef, u64::MAX];
        let gpu_light = MetalHasher::cache_only(cache.clone())?;
        let dataset = Dataset::new(&cache, &NeverCancel)?;
        let gpu_full = MetalHasher::with_dataset(cache, &dataset)?;
        for input in [&b""[..], b"Mozaga production boundary"] {
            let a = gpu_light.hash_batch(input, &nonces)?;
            let b = gpu_full.hash_batch(input, &nonces)?;
            for (i, n) in nonces.iter().enumerate() {
                let want = cpu.hash(input, *n)?;
                assert_eq!(a[i], want, "cache-mode nonce {n}");
                assert_eq!(b[i], want, "dataset-mode nonce {n}");
            }
        }
        Ok(())
    }
}
