// ============================================================================
// Default heap
// ============================================================================

extern "C" {
    /// First address past the module's static data, defined by the linker.
    static __heap_base: u8;
}

const WASM_PAGE_BYTES: usize = 65_536;

static mut HEAP_NEXT: usize = 0;
static mut HEAP_LAST: usize = 0;

/// Makes sure linear memory reaches `end`, growing it when needed.
unsafe fn heap_reserve(end: usize) -> bool {
    let have = core::arch::wasm32::memory_size(0) * WASM_PAGE_BYTES;
    if end <= have {
        return true;
    }
    let pages = (end - have + WASM_PAGE_BYTES - 1) / WASM_PAGE_BYTES;
    core::arch::wasm32::memory_grow(0, pages) != usize::MAX
}

/// Bump allocator over WebAssembly linear memory.
///
/// A contract runs once per action and its memory is thrown away afterwards, so memory is handed
/// out front to back and only the most recent block is ever reclaimed or grown in place. Growing
/// the last block in place is what keeps a `Vec` or `String` that is being appended to from
/// copying itself on every growth step.
pub struct ContractHeap;

unsafe impl core::alloc::GlobalAlloc for ContractHeap {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let mut next = HEAP_NEXT;
        if next == 0 {
            next = core::ptr::addr_of!(__heap_base) as usize;
        }
        let align = layout.align();
        let start = match next.checked_add(align - 1) {
            Some(v) => v & !(align - 1),
            None => return core::ptr::null_mut(),
        };
        let end = match start.checked_add(layout.size()) {
            Some(v) => v,
            None => return core::ptr::null_mut(),
        };
        if !heap_reserve(end) {
            return core::ptr::null_mut();
        }
        HEAP_LAST = start;
        HEAP_NEXT = end;
        start as *mut u8
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: core::alloc::Layout) {
        if ptr as usize == HEAP_LAST {
            HEAP_NEXT = HEAP_LAST;
        }
    }

    unsafe fn realloc(
        &self,
        ptr: *mut u8,
        layout: core::alloc::Layout,
        new_size: usize,
    ) -> *mut u8 {
        if ptr as usize == HEAP_LAST {
            let end = match (ptr as usize).checked_add(new_size) {
                Some(v) => v,
                None => return core::ptr::null_mut(),
            };
            if !heap_reserve(end) {
                return core::ptr::null_mut();
            }
            HEAP_NEXT = end;
            return ptr;
        }
        if new_size <= layout.size() {
            return ptr;
        }
        let fresh = self.alloc(core::alloc::Layout::from_size_align_unchecked(
            new_size,
            layout.align(),
        ));
        if !fresh.is_null() {
            core::ptr::copy_nonoverlapping(ptr, fresh, layout.size());
        }
        fresh
    }
}

#[global_allocator]
static ANTELOPE_CONTRACT_HEAP: ContractHeap = ContractHeap;
