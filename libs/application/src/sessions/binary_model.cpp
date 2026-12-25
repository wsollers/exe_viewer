#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/storage/paths.hpp>
#include <peelf/symbols/discovery/debug_symbols.hpp>

#include <peelf/foundation/error.hpp>
#include <peelf/foundation/sha256.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <exception>
#include <format>
#include <peelf/storage/bytes.hpp>
#include <functional>
#include <limits>
#include <mutex>
#include <new>
#include <thread>
#include <utility>

namespace viewer {
namespace {
} // namespace

    class BinaryModel::AsyncScriptRunner {
    public:
        struct WorkerLaunchInput {
            std::reference_wrapper<peelf::ScriptExecutor> execute;
            ScriptExecutionStamp expected_stamp{};
            bool live_target{false};
            bool remote_gdb_rsp{false};
            bool allow_mutations_effective{false};
            std::size_t slice_index{0};
            std::filesystem::path backing_path{};
            std::vector<peelf::PatchInterval> prior_patches{};
            peelf::storage::ByteLease baseline{};
            peelf::storage::ByteLease image_bytes{};
            std::shared_ptr<peelf::IProcessSession> live_session{};
            peelf::TargetCapabilityMatrix capabilities{};
            peelf::ProjectWorkspace workspace{};
            std::string script_source{};
            peelf::ScriptLimits limits{};
            std::string chunk_name{};
            std::shared_ptr<peelf::IFrameSource> monitor{};
        };

        AsyncScriptRunner() = default;
        ~AsyncScriptRunner() noexcept {
            cancel();
            wait_for_idle();
        }
        AsyncScriptRunner(const AsyncScriptRunner&) = delete;
        AsyncScriptRunner& operator=(const AsyncScriptRunner&) = delete;
        AsyncScriptRunner(AsyncScriptRunner&&) = delete;
        AsyncScriptRunner& operator=(AsyncScriptRunner&&) = delete;

        void start(WorkerLaunchInput input) {
            reset_for_launch(input.expected_stamp, input.allow_mutations_effective);

            struct LaunchRollbackGuard {
                AsyncScriptRunner* self{nullptr};
                bool committed{false};
                explicit LaunchRollbackGuard(AsyncScriptRunner* s) noexcept : self(s) {}
                LaunchRollbackGuard(const LaunchRollbackGuard&) = delete;
                LaunchRollbackGuard& operator=(const LaunchRollbackGuard&) = delete;
                LaunchRollbackGuard(LaunchRollbackGuard&&) = delete;
                LaunchRollbackGuard& operator=(LaunchRollbackGuard&&) = delete;
                ~LaunchRollbackGuard() noexcept {
                    if (!committed && self != nullptr) {
                        self->rollback_failed_launch();
                    }
                }
            } launch_guard{this};

            worker_ = std::jthread(
                [this, job = std::move(input)](std::stop_token stop_token) mutable noexcept {
                    const ScriptExecutionStamp expected_stamp = job.expected_stamp;
                    const bool allow_mutations_effective = job.allow_mutations_effective;
                    try {
                        AsyncScriptOutcome out{};
                        out.expected_stamp = expected_stamp;
                        out.allow_mutations_effective = allow_mutations_effective;

                        if (stop_token.stop_requested()) {
                            out.status = AsyncScriptStatus::Cancelled;
                            out.script_result.error_kind = peelf::ScriptErrorKind::Cancelled;
                            out.script_result.error_message = "Lua script execution cancelled";
                            publish_outcome(std::move(out));
                            return;
                        }

                        std::unique_ptr<peelf::IBinaryImage> worker_image{};
                        if (!job.image_bytes.empty()) {
                            peelf::BinaryOpenOptions open_opts{};
                            open_opts.selected_slice_index = job.slice_index;
                            auto parsed = peelf::open_binary_image(job.image_bytes, open_opts);
                            if (parsed.has_value()) {
                                worker_image = std::move(*parsed);
                            } else if (!job.live_target) {
                                out.status = AsyncScriptStatus::Failed;
                                out.script_result.error_kind =
                                    peelf::ScriptErrorKind::InvalidConfiguration;
                                out.script_result.error_message = parsed.error().message;
                                publish_outcome(std::move(out));
                                return;
                            }
                        }

                        std::optional<peelf::PagedBinaryImage> worker_paged_image{};
                        if (!job.live_target && job.allow_mutations_effective &&
                            !job.backing_path.empty()) {
                            auto opened = peelf::PagedBinaryImage::open(job.backing_path, job.baseline);
                            if (!opened.has_value()) {
                                out.status = AsyncScriptStatus::Failed;
                                out.script_result.error_kind =
                                    peelf::ScriptErrorKind::InvalidConfiguration;
                                out.script_result.error_message = opened.error().message;
                                publish_outcome(std::move(out));
                                return;
                            }
                            worker_paged_image = std::move(*opened);
                            if (!job.prior_patches.empty()) {
                                auto tx = worker_paged_image->begin_transaction("Seed prior patches");
                                for (const peelf::PatchInterval& p : job.prior_patches) {
                                    if (auto wr = tx.write(p.offset, p.patched); !wr.has_value()) {
                                        out.status = AsyncScriptStatus::Failed;
                                        out.script_result.error_kind =
                                            peelf::ScriptErrorKind::InvalidConfiguration;
                                        out.script_result.error_message = wr.error().message;
                                        publish_outcome(std::move(out));
                                        return;
                                    }
                                }
                                if (auto cm = tx.commit(); !cm.has_value()) {
                                    out.status = AsyncScriptStatus::Failed;
                                    out.script_result.error_kind =
                                        peelf::ScriptErrorKind::InvalidConfiguration;
                                    out.script_result.error_message = cm.error().message;
                                    publish_outcome(std::move(out));
                                    return;
                                }
                            }
                        }

                        peelf::ScriptContext ctx{};
                        ctx.image = worker_image.get();
                        ctx.raw_bytes = worker_image != nullptr
                                            ? std::span<const std::uint8_t>(job.image_bytes)
                                            : std::span<const std::uint8_t>{};
                        ctx.live_session = job.live_session.get();
                        ctx.crash_dump = dynamic_cast<peelf::ICrashDumpSession*>(
                            job.live_session.get());
                        ctx.paged_image =
                            worker_paged_image.has_value() ? &*worker_paged_image : nullptr;
                        ctx.workspace = &job.workspace;
                        ctx.capabilities = job.capabilities;
                        ctx.allow_mutations = job.allow_mutations_effective;
                        ctx.is_read_only = !job.allow_mutations_effective;
                        ctx.remote_gdb_rsp = job.remote_gdb_rsp;
                        ctx.monitor = job.monitor.get();

                        peelf::ScriptExecutionResult exec_res = job.execute(
                            job.script_source,
                            ctx,
                            job.limits,
                            stop_token,
                            job.chunk_name);

                        out.committed_workspace = std::move(job.workspace);
                        if (exec_res.ok) {
                            out.status = AsyncScriptStatus::Succeeded;
                        } else if (exec_res.error_kind == peelf::ScriptErrorKind::Cancelled ||
                                   stop_token.stop_requested()) {
                            out.status = AsyncScriptStatus::Cancelled;
                        } else {
                            out.status = AsyncScriptStatus::Failed;
                        }
                        out.script_result = std::move(exec_res);
                        publish_outcome(std::move(out));
                    } catch (const std::bad_alloc&) {
                        publish_preallocated_failure(/*is_oom=*/true, stop_token.stop_requested());
                    } catch (const std::exception& e) {
                        publish_exception_failure(expected_stamp,
                                                  allow_mutations_effective,
                                                  e.what(),
                                                  stop_token.stop_requested());
                    } catch (...) {
                        publish_preallocated_failure(/*is_oom=*/false, stop_token.stop_requested());
                    }
                });
            launch_guard.committed = true;
        }

        void cancel() noexcept {
            if (worker_.joinable()) {
                (void)worker_.request_stop();
            }
        }

        [[nodiscard]] bool is_running() const noexcept {
            return running_.load(std::memory_order_acquire);
        }

        void wait_for_idle() noexcept {
            if (worker_.joinable()) {
                worker_.join();
            }
        }

        void clear_pending() noexcept {
            std::scoped_lock lock(mutex_);
            pending_outcome_.reset();
        }

        [[nodiscard]] std::optional<AsyncScriptOutcome> poll_completed(
            ScriptExecutionStamp current_stamp) {
            if (running_.load(std::memory_order_acquire)) {
                return std::nullopt;
            }
            std::optional<AsyncScriptOutcome> harvested{};
            {
                std::scoped_lock lock(mutex_);
                if (!pending_outcome_.has_value()) {
                    return std::nullopt;
                }
                harvested = std::move(pending_outcome_);
                pending_outcome_.reset();
            }
            if (worker_.joinable()) {
                worker_.join();
            }
            if (harvested->expected_stamp != current_stamp) {
                harvested->status = AsyncScriptStatus::StaleDiscarded;
                harvested->mutations_applied_to_model = false;
                harvested->apply_diagnostic =
                    "Target binary, patch, or annotation state changed while script was executing; staged mutations discarded.";
            }
            return harvested;
        }

    private:
        void reset_for_launch(ScriptExecutionStamp expected_stamp, bool allow_mutations_effective) {
            cancel();
            wait_for_idle();

            AsyncScriptOutcome pre_oom{};
            pre_oom.status = AsyncScriptStatus::Failed;
            pre_oom.expected_stamp = expected_stamp;
            pre_oom.allow_mutations_effective = allow_mutations_effective;
            pre_oom.script_result.error_kind = peelf::ScriptErrorKind::MemoryLimitExceeded;
            pre_oom.script_result.error_message =
                "Out of memory in background Lua script worker";

            AsyncScriptOutcome pre_unknown{};
            pre_unknown.status = AsyncScriptStatus::Failed;
            pre_unknown.expected_stamp = expected_stamp;
            pre_unknown.allow_mutations_effective = allow_mutations_effective;
            pre_unknown.script_result.error_kind = peelf::ScriptErrorKind::RuntimeError;
            pre_unknown.script_result.error_message =
                "Unhandled exception in background Lua script worker";

            std::scoped_lock lock(mutex_);
            pending_outcome_.reset();
            oom_outcome_ = std::move(pre_oom);
            unknown_exception_outcome_ = std::move(pre_unknown);
            running_.store(true, std::memory_order_release);
        }

        void rollback_failed_launch() noexcept {
            {
                std::scoped_lock lock(mutex_);
                pending_outcome_.reset();
            }
            running_.store(false, std::memory_order_release);
        }

        void publish_outcome(AsyncScriptOutcome outcome) noexcept {
            {
                std::scoped_lock lock(mutex_);
                pending_outcome_ = std::move(outcome);
            }
            running_.store(false, std::memory_order_release);
        }

        void publish_preallocated_failure(bool is_oom, bool stop_requested) noexcept {
            {
                std::scoped_lock lock(mutex_);
                AsyncScriptOutcome& fallback = is_oom ? oom_outcome_ : unknown_exception_outcome_;
                if (stop_requested && !is_oom) {
                    fallback.status = AsyncScriptStatus::Cancelled;
                    fallback.script_result.error_kind = peelf::ScriptErrorKind::Cancelled;
                }
                pending_outcome_ = std::move(fallback);
            }
            running_.store(false, std::memory_order_release);
        }

        void publish_exception_failure(ScriptExecutionStamp expected_stamp,
                                       bool allow_mutations_effective,
                                       const char* what_msg,
                                       bool stop_requested) noexcept {
            try {
                AsyncScriptOutcome out{};
                out.status = AsyncScriptStatus::Failed;
                out.expected_stamp = expected_stamp;
                out.allow_mutations_effective = allow_mutations_effective;
                out.script_result.error_kind = peelf::ScriptErrorKind::RuntimeError;
                out.script_result.error_message =
                    (what_msg != nullptr && *what_msg != '\0')
                        ? std::string(what_msg)
                        : std::string("Unhandled std::exception in background Lua script worker");
                publish_outcome(std::move(out));
            } catch (...) {
                publish_preallocated_failure(/*is_oom=*/true, stop_requested);
            }
        }

        mutable std::mutex mutex_{};
        std::atomic<bool> running_{false};
        std::optional<AsyncScriptOutcome> pending_outcome_{};
        AsyncScriptOutcome oom_outcome_{};
        AsyncScriptOutcome unknown_exception_outcome_{};
        std::jthread worker_{};
    };

    BinaryModel::BinaryModel()
        : script_runner_(std::make_unique<AsyncScriptRunner>()) {
        reset_timeline_sources();
    }

    BinaryModel::PreMoveTeardown::PreMoveTeardown(PreMoveTeardown&& other) noexcept
        : owner(nullptr)
        , hook(std::move(other.hook)) {
        if (other.owner != nullptr) {
            other.owner->cancel_and_join_workers();
            other.owner = nullptr;
        }
    }

    BinaryModel::PreMoveTeardown& BinaryModel::PreMoveTeardown::operator=(
        PreMoveTeardown&& other) noexcept {
        if (this != &other) {
            if (owner != nullptr) {
                owner->cancel_and_join_workers();
                owner->release_live_sessions();
            }
            if (other.owner != nullptr) {
                other.owner->cancel_and_join_workers();
                other.owner = nullptr;
            }
            if (!hook && other.hook) {
                hook = std::move(other.hook);
            } else {
                other.hook = {};
            }
        }
        return *this;
    }

    BinaryModel::~BinaryModel() noexcept {
        cancel_and_join_workers();
        release_live_sessions();
    }
    BinaryModel::BinaryModel(BinaryModel&&) noexcept = default;
    BinaryModel& BinaryModel::operator=(BinaryModel&&) noexcept = default;

    void BinaryModel::cancel_and_join_workers() noexcept {
        if (script_runner_ != nullptr) {
            script_runner_->cancel();
            script_runner_->wait_for_idle();
            script_runner_->clear_pending();
        }
        if (teardown_guard_.hook) {
            try {
                teardown_guard_.hook();
            } catch (...) {
            }
        }
    }

    void BinaryModel::release_live_sessions() noexcept {
        debug_timeline_source_.reset();
        execution_timeline_.clear(true);
        execution_timeline_.clear_sources();
        session_.reset();
        if (debug_session_ != nullptr) {
            try {
                (void)debug_session_->detach();
            } catch (...) {
            }
            debug_session_.reset();
        }
    }

    void BinaryModel::reset_timeline_sources() {
        debug_timeline_source_.reset();
        execution_timeline_.clear(true);
        execution_timeline_.clear_sources();
        execution_timeline_.register_source(peelf::create_syscall_timeline_source());
        execution_timeline_.register_source(peelf::create_etw_timeline_source());
    }

    void BinaryModel::reset_all() {
        teardown_guard_.owner = this;
        cancel_and_join_workers();
        last_script_outcome_.reset();
        ++content_generation_;
        cached_content_sha256_.clear();
        cached_sha256_generation_ = std::numeric_limits<std::uint64_t>::max();
        cached_sha256_revision_ = std::numeric_limits<std::uint64_t>::max();
        source_kind_ = BinarySourceKind::None;
        live_target_kind_ = LiveViewTargetKind::None;
        format_ = BinaryFormat::None;
        architecture_ = peelf::Architecture::Unknown;
        endianness_ = peelf::Endianness::Little;
        file_info_ = {};
        container_info_ = {};
        active_slice_index_ = 0;
        bytes_ = {};
        live_backing_file_bytes_ = {};
        live_module_snapshot_bytes_.clear();
        sections_.clear();
        image_.reset();
        editable_image_.reset();
        symbol_index_ = {};
        function_index_ = {};
        rtti_report_ = {};
        analysis_thumb_mode_ = false;
        debug_symbols_by_key_.clear();
        debug_types_by_key_.clear();
        debug_functions_by_key_.clear();
        source_lines_by_key_.clear();
        auto_loaded_debug_keys_.clear();
        module_symbols_.clear();
        fetched_debug_keys_.clear();
        active_debug_types_.clear();
        active_source_lines_.clear();
        applied_structures_.clear();
        custom_c_types_source_.clear();
        custom_c_types_abi_ = CTypeAbiMode::AutoTarget;
        custom_types_.clear();
        bookmarks_.clear();
        patch_metadata_by_offset_.clear();
        ++structure_binding_revision_;
        ++bookmark_revision_;
        ++annotation_revision_;
        release_live_sessions();
        debug_breakpoints_.clear();
        last_synced_debug_stop_revision_ = 0;
        previous_debug_registers_.clear();
        current_debug_registers_.clear();
        has_previous_debug_stop_ = false;
        resolved_exe_path_.reset();
        regions_.clear();
        memory_summary_ = {};
        address_space_clusters_.clear();
        modules_.clear();
        active_module_index_.reset();
        active_region_index_.reset();
        live_window_base_ = 0;
        live_window_size_ = 0;
        live_patches_.clear();
        threads_.clear();
        threads_status_ = {};
        selected_tid_.reset();
        selected_thread_context_ = {};
        selected_thread_stack_ = {};
        selected_thread_locals_ = {};
        header_flags_ = {};
        process_env_ = {};
        thread_env_ = {};
        handlers_report_ = {};
        security_audit_ = {};
        pe_rich_header_.reset();
        clr_metadata_.reset();
        clr_metadata_error_.clear();
        crypto_hits_.clear();
        executable_settings_ = {};
        environment_redaction_policy_ = peelf::EnvironmentRedactionPolicy::RedactSensitiveDefault;
        launched_debug_session_ = false;
        captured_snapshots_.clear();
        latest_snapshot_diff_.reset();
        timeline_proven_dynamic_bases_.clear();
        reset_timeline_sources();
        process_internals_ = {};
        process_internals_loaded_ = false;
        thread_cpu_baselines_.reset();
        target_profile_ = {};
        capability_matrix_ = peelf::capabilities_for(target_profile_, provider_facts_);
        target_instance_id_ = {};
        backing_identity_status_ = {};
        next_capture_revision_ = 0;
        in_coordinated_attach_ = false;
        static_image_stamp_ = {};
        memory_map_stamp_ = {};
        threads_stamp_ = {};
        selected_thread_stamp_ = {};
        runtime_stamp_ = {};
        process_internals_stamp_ = {};
        last_diagnostic_.clear();
    }

    void BinaryModel::recompute_capabilities() noexcept {
        try {
            const peelf::IProcessSession* underlying_session =
                is_live_process()
                    ? (debug_session_ != nullptr ? &debug_session_->session() : session_.get())
                    : nullptr;
            const bool dbg_active =
                debug_session_ != nullptr ||
                (underlying_session != nullptr &&
                 !underlying_session->is_read_only() &&
                 !underlying_session->is_crash_dump());
            const auto* gdb_ro = dynamic_cast<const peelf::IGdbRemoteSession*>(underlying_session);
            const auto* gdb_dbg =
                dynamic_cast<const peelf::IGdbRemoteDebugSession*>(debug_session_.get());
            target_profile_ = peelf::derive_target_descriptor(
                image_.get(),
                underlying_session,
                dbg_active,
                gdb_ro != nullptr || gdb_dbg != nullptr);
            if (!is_live_process() && source_kind_ == BinarySourceKind::None) {
                target_profile_ = {};
            }
            peelf::ProviderFacts effective_facts = provider_facts_;
            if (gdb_ro != nullptr || gdb_dbg != nullptr) {
                effective_facts.remote_gdb_stub_available = true;
            }
            capability_matrix_ = peelf::capabilities_for(target_profile_, effective_facts);
            if (gdb_dbg != nullptr) {
                const peelf::TargetCapabilityMatrix sess_mat = gdb_dbg->capability_matrix();
                std::array<peelf::Capability, peelf::kOperationCount> merged{};
                const auto base_entries = capability_matrix_.entries();
                std::copy(base_entries.begin(), base_entries.end(), merged.begin());
                for (const peelf::Operation op : {
                         peelf::Operation::SoftwareBreakpoints,
                         peelf::Operation::HardwareWatchpoints,
                         peelf::Operation::ExecutionTimeline}) {
                    merged[static_cast<std::size_t>(op)] = sess_mat.get(op);
                }
                effective_facts.remote_gdb_stub_available =
                    sess_mat.provider_facts().remote_gdb_stub_available;
                capability_matrix_ = peelf::TargetCapabilityMatrix(
                    target_profile_, effective_facts, std::move(merged));
            } else if (gdb_ro != nullptr && !dbg_active) {
                std::array<peelf::Capability, peelf::kOperationCount> merged{};
                const auto base_entries = capability_matrix_.entries();
                std::copy(base_entries.begin(), base_entries.end(), merged.begin());
                merged[static_cast<std::size_t>(peelf::Operation::SoftwareBreakpoints)] =
                    peelf::Capability{
                        .operation = peelf::Operation::SoftwareBreakpoints,
                        .state = peelf::SupportState::Unsupported,
                        .provider_available = effective_facts.remote_gdb_stub_available,
                        .provider_name = "gdb_rsp",
                        .reason = "Read-only GDB RSP session; connect via Opt-In GDB Remote Debugger for software breakpoints",
                    };
                merged[static_cast<std::size_t>(peelf::Operation::HardwareWatchpoints)] =
                    peelf::Capability{
                        .operation = peelf::Operation::HardwareWatchpoints,
                        .state = peelf::SupportState::Unsupported,
                        .provider_available = effective_facts.remote_gdb_stub_available,
                        .provider_name = "gdb_rsp",
                        .reason = "Read-only GDB RSP session; connect via Opt-In GDB Remote Debugger for watchpoints",
                    };
                capability_matrix_ = peelf::TargetCapabilityMatrix(
                    target_profile_, effective_facts, std::move(merged));
            }
        } catch (...) {
        }
    }

    void BinaryModel::set_provider_facts(peelf::ProviderFacts facts) noexcept {
        provider_facts_ = facts;
        recompute_capabilities();
    }

    void BinaryModel::mark_live_volatile_stamps_stale(bool include_paused_stamps) noexcept {
        auto degrade = [include_paused_stamps](peelf::CaptureStamp& stamp) noexcept {
            if (stamp.availability == peelf::CaptureAvailability::Complete ||
                stamp.availability == peelf::CaptureAvailability::Partial) {
                if (include_paused_stamps || !stamp.target_paused) {
                    stamp.availability = peelf::CaptureAvailability::Stale;
                }
            }
        };
        degrade(memory_map_stamp_);
        degrade(threads_stamp_);
        degrade(selected_thread_stamp_);
        degrade(runtime_stamp_);
        degrade(process_internals_stamp_);
    }

    peelf::CaptureStamp BinaryModel::advance_live_capture_stamp(
        peelf::CaptureAvailability availability) noexcept {
        const bool paused = is_process_suspended() || is_crash_dump();
        if (!in_coordinated_attach_ && !paused) {
            mark_live_volatile_stamps_stale(false);
        }
        return peelf::CaptureStamp::capture_now(
            target_instance_id_,
            ++next_capture_revision_,
            paused,
            availability);
    }

    bool BinaryModel::load_file(const std::string& path) {
        const auto native = peelf::storage::native_path_from_utf8(path);
        if (!native) {
            last_diagnostic_ = peelf::storage::to_error(native.error()).message;
            return false;
        }
        auto input_file = peelf::storage::load_file(*native, peelf::storage::image_limit);
        if (!input_file) {
            last_diagnostic_ = input_file.error().message;
            return false;
        }
        if (input_file->size() < 2) {
            last_diagnostic_ = "File is too small to be a PE or ELF image";
            return false;
        }

        // Offline crash dumps (`WU-14`: Windows `"MDMP"` .dmp and Linux ELF `ET_CORE`)
        // must be detected BEFORE `peelf::parse_image`, since `ET_CORE` begins with `\x7FELF`.
        if (peelf::is_crash_dump_bytes(input_file->bytes())) {
            auto opened_dump = peelf::open_crash_dump_bytes({input_file->begin(), input_file->end()}, *native);
            if (!opened_dump.has_value()) {
                const std::string err = opened_dump.error().message;
                last_diagnostic_ = err;
                return false;
            }
            auto attached = attach_session(std::move(*opened_dump));
            if (!attached.has_value()) {
                const std::string err = attached.error().message;
                reset_all();
                last_diagnostic_ = err;
                return false;
            }
            if (file_info_.path.empty() || file_info_.path.starts_with("[")) {
                file_info_.path = path;
            }
            return true;
        }

        auto parsed = peelf::open_binary_image(input_file->bytes());
        if (!parsed) {
            last_diagnostic_ = parsed.error().message;
            return false;
        }
        reset_all();
        bytes_ = std::move(*input_file);
        if (auto inspected = peelf::inspect_binary_container(bytes_); inspected.has_value()) {
            container_info_ = std::move(*inspected);
        }

        {
            image_ = std::move(*parsed);
            active_slice_index_ = image_->container_slice_index();
            architecture_ = image_->architecture();
            endianness_ = image_->endianness();
        }

        // PE (MZ) -> unified PeImage.
        if (bytes_[0] == 'M' && bytes_[1] == 'Z') {
            const bool loaded = load_pe(path);
            if (loaded) {
                ++content_generation_;
                source_kind_ = BinarySourceKind::StaticFile;
                if (auto editable = peelf::PagedBinaryImage::open(*native, bytes_)) {
                    editable_image_ = std::move(*editable);
                }
                const peelf::ImageIdentity bid = peelf::extract_image_identity(
                    *image_, bytes_);
                target_instance_id_ = peelf::TargetInstanceId{
                    .backend = peelf::BackendKind::StaticFile,
                    .image_sha256 = content_sha256(),
                    .build_id_or_pdb_guid = bid.primary_identifier(),
                };
                static_image_stamp_ = peelf::CaptureStamp::capture_now(
                    target_instance_id_,
                    ++next_capture_revision_,
                    true,
                    peelf::CaptureAvailability::Complete);
                memory_map_stamp_ = peelf::CaptureStamp::unavailable_for(target_instance_id_);
                threads_stamp_ = peelf::CaptureStamp::unavailable_for(target_instance_id_);
                selected_thread_stamp_ = peelf::CaptureStamp::unavailable_for(target_instance_id_);
                process_internals_stamp_ = peelf::CaptureStamp::unavailable_for(target_instance_id_);
                (void)auto_load_debug_info_for_current_image(*native);
                rebuild_symbol_index();
                runtime_stamp_ = peelf::CaptureStamp::capture_now(
                    target_instance_id_,
                    ++next_capture_revision_,
                    true,
                    peelf::CaptureAvailability::Partial);
                recompute_capabilities();
            }
            return loaded;
        }

        // ELF / Mach-O -> identity from the unified image.
        if (image_ && (image_->format() == peelf::Format::ELF ||
                       image_->format() == peelf::Format::MachO)) {
            const bool loaded = image_->format() == peelf::Format::ELF
                ? load_elf(path)
                : load_macho(path);
            if (loaded) {
                ++content_generation_;
                source_kind_ = BinarySourceKind::StaticFile;
                if (auto editable = peelf::PagedBinaryImage::open(*native, bytes_)) {
                    editable_image_ = std::move(*editable);
                }
                const peelf::ImageIdentity bid = peelf::extract_image_identity(
                    *image_, bytes_);
                target_instance_id_ = peelf::TargetInstanceId{
                    .backend = peelf::BackendKind::StaticFile,
                    .image_sha256 = content_sha256(),
                    .build_id_or_pdb_guid = bid.primary_identifier(),
                };
                static_image_stamp_ = peelf::CaptureStamp::capture_now(
                    target_instance_id_,
                    ++next_capture_revision_,
                    true,
                    peelf::CaptureAvailability::Complete);
                memory_map_stamp_ = peelf::CaptureStamp::unavailable_for(target_instance_id_);
                threads_stamp_ = peelf::CaptureStamp::unavailable_for(target_instance_id_);
                selected_thread_stamp_ = peelf::CaptureStamp::unavailable_for(target_instance_id_);
                process_internals_stamp_ = peelf::CaptureStamp::unavailable_for(target_instance_id_);
                (void)auto_load_debug_info_for_current_image(*native);
                rebuild_symbol_index();
                runtime_stamp_ = peelf::CaptureStamp::capture_now(
                    target_instance_id_,
                    ++next_capture_revision_,
                    true,
                    peelf::CaptureAvailability::Partial);
                recompute_capabilities();
            }
            return loaded;
        }

        reset_all();
        last_diagnostic_ = "Unsupported executable format: " + path;
        return false;
    }

    peelf::TargetLayout BinaryModel::target_layout() const noexcept {
        if (image_ != nullptr) {
            return peelf::TargetLayout::from_image(*image_);
        }
        const bool is_32bit =
            architecture_ == peelf::Architecture::X86 ||
            architecture_ == peelf::Architecture::ARM ||
            architecture_ == peelf::Architecture::RISCV32 ||
            architecture_ == peelf::Architecture::PowerPC ||
            architecture_ == peelf::Architecture::MIPS32;
        return peelf::TargetLayout::from_arch(architecture_, !is_32bit, endianness_);
    }

    std::span<const std::uint8_t> BinaryModel::analysis_image_bytes() const noexcept {
        if (!is_live_process()) {
            return bytes_;
        }
        if (!live_backing_file_bytes_.empty()) {
            return live_backing_file_bytes_;
        }
        return live_module_snapshot_bytes_;
    }

    std::uint64_t BinaryModel::analysis_image_size() const noexcept {
        if (!is_live_process()) {
            return view_size();
        }
        const auto backing = static_cast<std::uint64_t>(analysis_image_bytes().size());
        return std::max(view_size(), backing);
    }

    std::uint64_t BinaryModel::view_base_address() const noexcept {
        return is_live_process() ? live_window_base_ : 0u;
    }

    std::uint64_t BinaryModel::view_size() const noexcept {
        if (is_live_process()) {
            return live_window_size_;
        }
        if (editable_image_) {
            return editable_image_->size();
        }
        return static_cast<std::uint64_t>(bytes_.size());
    }

    std::optional<std::uint64_t> BinaryModel::offset_to_virtual_address(std::uint64_t offset) const noexcept {
        if (is_live_process()) {
            if (offset >= live_window_size_ ||
                offset > std::numeric_limits<std::uint64_t>::max() - live_window_base_) {
                return std::nullopt;
            }
            return live_window_base_ + offset;
        }
        if (image_) {
            return image_->file_offset_to_virtual_address(offset);
        }
        return std::nullopt;
    }

    std::optional<std::uint64_t> BinaryModel::virtual_address_to_offset(
        std::uint64_t virtual_address) const noexcept {
        if (is_live_process()) {
            if (virtual_address >= live_window_base_ &&
                (virtual_address - live_window_base_) < live_window_size_) {
                return virtual_address - live_window_base_;
            }
            return std::nullopt;
        }
        if (image_) {
            return image_->virtual_address_to_file_offset(virtual_address);
        }
        return std::nullopt;
    }

    bool BinaryModel::load_pe(const std::string& path) {
        if (!image_ || image_->format() != peelf::Format::PE) {
            format_ = BinaryFormat::None;
            sections_.clear();
            return false;
        }

        format_ = BinaryFormat::PE;

        file_info_.path = path;
        file_info_.format_str = "PE";
        file_info_.arch_str = std::string(peelf::to_string(image_->architecture()));
        file_info_.size_bytes = bytes_.size();
        file_info_.entry_point = image_->entry_point();

        file_info_.flags.clear();
        file_info_.flags.push_back(image_->is_64bit() ? "64-bit" : "32-bit");
        if (const peelf::PeHeader* hdr = image_->pe_header(); hdr != nullptr) {
            if ((hdr->characteristics & 0x0002u) != 0u) file_info_.flags.push_back("Executable");
            if ((hdr->characteristics & 0x2000u) != 0u) file_info_.flags.push_back("DLL");
            if ((hdr->characteristics & 0x1000u) != 0u) file_info_.flags.push_back("System");
            if ((hdr->characteristics & 0x0020u) != 0u) file_info_.flags.push_back("LargeAddressAware");
        }

        sections_.clear();
        for (const auto& s : image_->sections()) {
            sections_.push_back(SectionInfo{
                .name = s.name,
                .address = s.virtual_address,
                .size = s.virtual_size != 0u ? s.virtual_size : s.file_size,
                .flags = static_cast<std::uint32_t>(s.raw_flags)
            });
        }

        return true;
    }

    bool BinaryModel::load_elf(const std::string& path) {
        if (!image_ || image_->format() != peelf::Format::ELF) {
            return false;
        }

        format_ = BinaryFormat::ELF;

        file_info_.path = path;
        file_info_.format_str = std::string(peelf::to_string(image_->format()));
        file_info_.arch_str = std::string(peelf::to_string(image_->architecture()));
        file_info_.size_bytes = bytes_.size();
        file_info_.entry_point = image_->entry_point();

        file_info_.flags.clear();
        file_info_.flags.push_back(std::string(peelf::to_string(image_->kind())));
        file_info_.flags.push_back(image_->is_64bit() ? "64-bit" : "32-bit");
        file_info_.flags.push_back(std::string(peelf::to_string(image_->endianness())));

        sections_.clear();
        for (const auto& s : image_->sections()) {
            std::uint32_t flags = 0;
            if (s.readable)   flags |= 0x4;
            if (s.writable)   flags |= 0x2;
            if (s.executable) flags |= 0x1;
            sections_.push_back(SectionInfo{
                .name = s.name,
                .address = s.virtual_address,
                .size = s.virtual_size,
                .flags = flags
            });
        }

        return true;
    }

    bool BinaryModel::load_macho(const std::string& path) {
        if (!image_ || image_->format() != peelf::Format::MachO) {
            return false;
        }

        format_ = BinaryFormat::MachO;

        file_info_.path = path;
        if (container_info_.is_universal_container && container_info_.slices.size() > 1u) {
            file_info_.format_str = std::format(
                "Mach-O (Universal slice {}/{})",
                active_slice_index_ + 1u,
                container_info_.slices.size());
        } else {
            file_info_.format_str = std::string(peelf::to_string(image_->format()));
        }

        if (active_slice_index_ < container_info_.slices.size() &&
            !container_info_.slices[active_slice_index_].arch_name.empty()) {
            file_info_.arch_str = std::format(
                "{} ({})",
                peelf::to_string(image_->architecture()),
                container_info_.slices[active_slice_index_].arch_name);
        } else {
            file_info_.arch_str = std::string(peelf::to_string(image_->architecture()));
        }
        file_info_.size_bytes = bytes_.size();
        file_info_.entry_point = image_->entry_point();

        file_info_.flags.clear();
        file_info_.flags.push_back(std::string(peelf::to_string(image_->kind())));
        file_info_.flags.push_back(image_->is_64bit() ? "64-bit" : "32-bit");
        file_info_.flags.push_back(std::string(peelf::to_string(image_->endianness())));
        if (container_info_.is_universal_container) {
            file_info_.flags.push_back("Universal Container");
        }
        if (const peelf::MachOHeader* mh = image_->macho_header(); mh != nullptr) {
            if (mh->has_pie()) {
                file_info_.flags.push_back("MH_PIE");
            }
            if (mh->is_arm64e) {
                file_info_.flags.push_back("arm64e PAC");
            }
        }

        sections_.clear();
        for (const auto& s : image_->sections()) {
            std::uint32_t flags = 0;
            if (s.readable)   flags |= 0x4;
            if (s.writable)   flags |= 0x2;
            if (s.executable) flags |= 0x1;
            sections_.push_back(SectionInfo{
                .name = s.name,
                .address = s.virtual_address,
                .size = s.virtual_size,
                .flags = flags
            });
        }

        return true;
    }

    bool BinaryModel::select_container_slice(std::size_t slice_index) {
        if (is_live_process() || source_kind_ != BinarySourceKind::StaticFile || bytes_.empty()) {
            last_diagnostic_ = "Universal container slice selection requires a loaded static file";
            return false;
        }
        if (!container_info_.is_universal_container || slice_index >= container_info_.slices.size()) {
            last_diagnostic_ = std::format(
                "Universal slice index {} is out of range ({} slice(s) available)",
                slice_index,
                container_info_.slices.size());
            return false;
        }
        if (image_ != nullptr && active_slice_index_ == slice_index &&
            image_->container_slice_index() == slice_index) {
            last_diagnostic_.clear();
            return true;
        }

        peelf::BinaryOpenOptions open_opts{};
        open_opts.selected_slice_index = slice_index;

        std::vector<std::uint8_t> effective_buf;
        std::span<const std::uint8_t> parse_span = bytes_;
        if (editable_image_ && editable_image_->dirty()) {
            if (auto eff = read_effective_bytes(0u, bytes_.size()); eff.has_value()) {
                effective_buf = std::move(*eff);
                parse_span = effective_buf;
            }
        }

        auto parsed = peelf::open_binary_image(parse_span, open_opts);
        if (!parsed.has_value()) {
            last_diagnostic_ = parsed.error().message;
            return false;
        }

        cancel_and_join_workers();
        last_script_outcome_.reset();

        const std::string current_path = file_info_.path;
        image_ = std::move(*parsed);
        active_slice_index_ = image_->container_slice_index();
        architecture_ = image_->architecture();
        endianness_ = image_->endianness();
        analysis_thumb_mode_ = false;
        if (!applied_structures_.empty()) {
            applied_structures_.clear();
            ++structure_binding_revision_;
        }
        if (!custom_c_types_source_.empty() && custom_c_types_abi_ == CTypeAbiMode::AutoTarget) {
            (void)compile_and_set_custom_c_types(custom_c_types_source_, custom_c_types_abi_);
        }
        if (!bookmarks_.empty()) {
            bookmarks_.clear();
            ++bookmark_revision_;
            ++annotation_revision_;
        }

        if (!load_macho(current_path)) {
            last_diagnostic_ = "Selected Universal container slice is not a Mach-O image";
            return false;
        }

        ++content_generation_;
        const peelf::ImageIdentity bid = peelf::extract_image_identity(*image_, parse_span);
        target_instance_id_ = peelf::TargetInstanceId{
            .backend = peelf::BackendKind::StaticFile,
            .image_sha256 = content_sha256(),
            .build_id_or_pdb_guid = bid.primary_identifier(),
        };
        static_image_stamp_ = peelf::CaptureStamp::capture_now(
            target_instance_id_,
            ++next_capture_revision_,
            true,
            peelf::CaptureAvailability::Complete);
        (void)auto_load_debug_info_for_current_image(peelf::storage::selected_path(current_path));
        rebuild_symbol_index();
        runtime_stamp_ = peelf::CaptureStamp::capture_now(
            target_instance_id_,
            ++next_capture_revision_,
            true,
            peelf::CaptureAvailability::Partial);
        recompute_capabilities();
        refresh_signatures_and_crypto();
        last_diagnostic_.clear();
        return true;
    }

    peelf::Result<peelf::MemorySample> BinaryModel::read_window_sample(std::uint64_t offset,
                                                                       std::uint64_t size) const {
        if (is_live_process()) {
            if (offset > live_window_size_ || size > live_window_size_ - offset) {
                return peelf::make_error("read window range exceeds active live view");
            }
            if (size > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
                return peelf::make_error("read window size exceeds platform limit");
            }
            const std::uint64_t va = live_window_base_ + offset;
            return peelf::read_memory_tolerant(
                *session_, regions_, va, static_cast<std::size_t>(size));
        }

        if (editable_image_) {
            auto effective = editable_image_->read_effective(offset, size);
            if (!effective) {
                return std::unexpected(effective.error());
            }
            peelf::MemorySample sample;
            sample.readable_count = effective->size();
            sample.bytes = std::move(*effective);
            sample.valid.assign(sample.bytes.size(), 1u);
            return sample;
        }

        if (!bytes_.empty()) {
            if (offset > bytes_.size() || size > bytes_.size() - offset) {
                return peelf::make_error("read range exceeds loaded buffer");
            }
            peelf::MemorySample sample;
            sample.readable_count = static_cast<std::size_t>(size);
            sample.bytes.assign(bytes_.begin() + static_cast<std::ptrdiff_t>(offset),
                                bytes_.begin() + static_cast<std::ptrdiff_t>(offset + size));
            sample.valid.assign(sample.bytes.size(), 1u);
            return sample;
        }

        return peelf::make_error("no binary image or live process is loaded");
    }

    peelf::Result<std::vector<std::uint8_t>> BinaryModel::read_effective_bytes(std::uint64_t offset,
                                                                               std::uint64_t size) const {
        if (is_live_process()) {
            auto sample = read_window_sample(offset, size);
            if (!sample) {
                return std::unexpected(sample.error());
            }
            if (size != 0 && sample->readable_count == 0) {
                return peelf::make_error("live memory range is unmapped or unreadable");
            }
            return std::move(sample->bytes);
        }

        if (!editable_image_) {
            if (!bytes_.empty()) {
                if (offset > bytes_.size() || size > bytes_.size() - offset) {
                    return peelf::make_error("read range exceeds loaded buffer");
                }
                return std::vector<std::uint8_t>(
                    bytes_.begin() + static_cast<std::ptrdiff_t>(offset),
                    bytes_.begin() + static_cast<std::ptrdiff_t>(offset + size));
            }
            return peelf::make_error("no editable binary image is loaded");
        }
        return editable_image_->read_effective(offset, size);
    }

    peelf::Result<std::vector<std::uint8_t>> BinaryModel::read_virtual_bytes(
        std::uint64_t virtual_address,
        std::uint64_t size) const {
        if (size > static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max())) {
            return peelf::make_error("requested byte count exceeds platform limit");
        }
        if (is_live_process()) {
            const peelf::MemorySample sample = peelf::read_memory_tolerant(
                *session_, regions_, virtual_address, static_cast<std::size_t>(size));
            if (size != 0 && sample.readable_count == 0) {
                return peelf::make_error("live virtual address range is unreadable");
            }
            return sample.bytes;
        }
        if (image_ != nullptr) {
            const auto file_off = image_->virtual_address_to_file_offset(virtual_address);
            if (!file_off) {
                return peelf::make_error("virtual address does not map to file bytes");
            }
            return read_effective_bytes(*file_off, size);
        }
        return peelf::make_error("no binary image or live process is loaded");
    }

    const std::string& BinaryModel::content_sha256() const {
        if (cached_sha256_generation_ == content_generation_ &&
            cached_sha256_revision_ == edit_revision_) {
            return cached_content_sha256_;
        }

        cached_sha256_generation_ = content_generation_;
        cached_sha256_revision_ = edit_revision_;
        cached_content_sha256_.clear();

        if (!has_file()) {
            return cached_content_sha256_;
        }

        if (!is_live_process()) {
            if (!editable_image_ || !editable_image_->dirty()) {
                cached_content_sha256_ = peelf::sha256_hex(bytes_);
                return cached_content_sha256_;
            }

            peelf::Sha256Hasher hasher;
            constexpr std::uint64_t kChunkSize = 64ull * 1024ull;
            const auto total = static_cast<std::uint64_t>(bytes_.size());
            for (std::uint64_t offset = 0; offset < total; offset += kChunkSize) {
                const std::uint64_t len = std::min(kChunkSize, total - offset);
                if (auto chunk = read_effective_bytes(offset, len)) {
                    hasher.update(*chunk);
                } else {
                    const auto start = static_cast<std::size_t>(offset);
                    const auto count = static_cast<std::size_t>(len);
                    hasher.update(std::span<const std::uint8_t>(bytes_).subspan(start, count));
                }
            }
            cached_content_sha256_ = hasher.finalize_hex();
            return cached_content_sha256_;
        }

        peelf::Sha256Hasher hasher;
        const std::uint64_t pid = session_ ? session_->pid() : 0u;
        const auto pid_bytes = std::bit_cast<std::array<std::uint8_t, sizeof(pid)>>(pid);
        const auto base_bytes =
            std::bit_cast<std::array<std::uint8_t, sizeof(live_window_base_)>>(live_window_base_);
        const auto size_bytes =
            std::bit_cast<std::array<std::uint8_t, sizeof(live_window_size_)>>(live_window_size_);
        hasher.update(pid_bytes);
        hasher.update(base_bytes);
        hasher.update(size_bytes);

        const std::span<const std::uint8_t> analysis_bytes = analysis_image_bytes();
        if (!analysis_bytes.empty()) {
            hasher.update(analysis_bytes);
        } else if (live_window_size_ > 0) {
            const std::uint64_t probe = std::min<std::uint64_t>(live_window_size_, 64ull * 1024ull);
            if (auto sample = read_window_sample(0, probe)) {
                hasher.update(sample->bytes);
            }
        }
        cached_content_sha256_ = hasher.finalize_hex();
        return cached_content_sha256_;
    }

    ScriptMutationEligibility BinaryModel::script_mutation_eligibility() const {
        if (!has_file()) {
            return ScriptMutationEligibility{
                .can_mutate_target = false,
                .reason = "Open a static binary image to stage or commit scripted mutations.",
            };
        }
        if (is_live_process()) {
            if (is_crash_dump()) {
                return ScriptMutationEligibility{
                    .can_mutate_target = false,
                    .reason =
                        "Crash dump and core targets are strictly read-only; scripted target mutations are disabled.",
                };
            }
            const peelf::IProcessSession* underlying_session =
                debug_session_ != nullptr ? &debug_session_->session() : session_.get();
            if (dynamic_cast<const peelf::IGdbRemoteSession*>(underlying_session) != nullptr ||
                dynamic_cast<const peelf::IGdbRemoteDebugSession*>(debug_session_.get()) != nullptr) {
                return ScriptMutationEligibility{
                    .can_mutate_target = false,
                    .reason =
                        "GDB Remote / QEMU RSP targets are read-only for scripting; scripted target mutations are disabled.",
                };
            }
            return ScriptMutationEligibility{
                .can_mutate_target = false,
                .reason =
                    "Live process inspection is strictly read-only; scripted target mutations are disabled.",
            };
        }
        if (!editable_image_.has_value()) {
            return ScriptMutationEligibility{
                .can_mutate_target = false,
                .reason = "Target binary has no editable backing image; read-only script execution only.",
            };
        }
        const peelf::Capability& patch_cap =
            capability_matrix_.get(peelf::Operation::StaticPatching);
        if (!patch_cap.can_execute()) {
            return ScriptMutationEligibility{
                .can_mutate_target = false,
                .reason = patch_cap.reason.empty()
                              ? std::string{"StaticPatching capability is unavailable for this target."}
                              : patch_cap.reason,
            };
        }
        return ScriptMutationEligibility{
            .can_mutate_target = true,
            .reason =
                "Editable static binary: opt-in transactional labels, comments, bookmarks, and byte patches are available.",
        };
    }

    peelf::Result<void> BinaryModel::start_script_execution(
        peelf::ScriptExecutor& execute,
        std::string script_source,
        peelf::ScriptLimits limits,
        bool request_allow_mutations,
        peelf::ProjectWorkspace initial_workspace,
        std::string chunk_name,
        std::shared_ptr<peelf::IFrameSource> monitor) {
        if (!has_file()) {
            return peelf::make_error("No binary image or live process target is loaded");
        }
        teardown_guard_.owner = this;
        if (script_runner_ == nullptr) {
            script_runner_ = std::make_unique<AsyncScriptRunner>();
        }
        if (script_runner_->is_running()) {
            return peelf::make_error("A Lua script is already executing in the background");
        }

        const ScriptMutationEligibility elig = script_mutation_eligibility();
        const bool allow_mutations_effective = request_allow_mutations && elig.can_mutate_target;

        if (initial_workspace.bookmarks().empty() && !bookmarks_.empty()) {
            for (const Bookmark& bm : bookmarks_) {
                if (!bm.is_file_offset) {
                    initial_workspace.add_bookmark(bm.address, bm.label);
                }
            }
        }

        AsyncScriptRunner::WorkerLaunchInput job{.execute = execute};
        job.expected_stamp = current_script_stamp();
        job.live_target = is_live_process();
        job.remote_gdb_rsp =
            (capability_matrix_.profile().backend == peelf::BackendKind::RemoteGdbRsp) ||
            (dynamic_cast<const peelf::IGdbRemoteSession*>(session_.get()) != nullptr);
        job.allow_mutations_effective = allow_mutations_effective;
        job.slice_index = active_slice_index_;
        job.capabilities = capability_matrix_;
        job.workspace = std::move(initial_workspace);
        job.script_source = std::move(script_source);
        job.limits = limits;
        job.chunk_name = std::move(chunk_name);
        job.monitor = std::move(monitor);

        if (job.live_target) {
            job.live_session = session_;
            if (image_ != nullptr) {
                const std::span<const std::uint8_t> analysis_span = analysis_image_bytes();
                job.image_bytes = peelf::storage::ByteLease::adopt({analysis_span.begin(), analysis_span.end()});
            }
        } else {
            job.backing_path = peelf::storage::selected_path(file_info_.path);
            job.baseline = bytes_;
            job.prior_patches = changed_intervals();
            if (job.prior_patches.empty()) {
                job.image_bytes = bytes_;
            } else {
                auto eff = read_effective_bytes(0u, bytes_.size());
                if (!eff.has_value()) {
                    return std::unexpected(eff.error());
                }
                job.image_bytes = peelf::storage::ByteLease::adopt(std::move(*eff));
            }
        }

        script_runner_->start(std::move(job));
        return {};
    }

    void BinaryModel::cancel_script_execution() noexcept {
        if (script_runner_ != nullptr) {
            script_runner_->cancel();
        }
    }

    bool BinaryModel::is_script_running() const noexcept {
        return script_runner_ != nullptr && script_runner_->is_running();
    }

    void BinaryModel::wait_for_script_idle() noexcept {
        if (script_runner_ != nullptr) {
            script_runner_->wait_for_idle();
        }
    }

    std::optional<AsyncScriptOutcome> BinaryModel::harvest_script_execution() {
        if (script_runner_ == nullptr) {
            return std::nullopt;
        }
        auto polled = script_runner_->poll_completed(current_script_stamp());
        if (!polled.has_value()) {
            return std::nullopt;
        }

        AsyncScriptOutcome outcome = std::move(*polled);
        if (outcome.status == AsyncScriptStatus::Succeeded &&
            outcome.script_result.ok &&
            outcome.script_result.committed &&
            outcome.allow_mutations_effective) {
            const auto& staged_patches = outcome.script_result.staged_summary.staged_patches;
            bool patch_ok = true;
            if (!staged_patches.empty()) {
                if (!editable_image_.has_value() || is_live_process()) {
                    patch_ok = false;
                    outcome.apply_diagnostic =
                        "Target binary no longer has an editable static backing image.";
                } else {
                    auto tx = editable_image_->begin_transaction("Lua script commit");
                    for (const peelf::StagedBytePatch& sp : staged_patches) {
                        if (auto wr = tx.write(sp.file_offset, sp.patched_bytes); !wr.has_value()) {
                            patch_ok = false;
                            outcome.apply_diagnostic = wr.error().message;
                            break;
                        }
                    }
                    if (patch_ok) {
                        if (auto cm = tx.commit(); !cm.has_value()) {
                            patch_ok = false;
                            outcome.apply_diagnostic = cm.error().message;
                        } else {
                            for (const peelf::StagedBytePatch& sp : staged_patches) {
                                patch_metadata_by_offset_[sp.file_offset] = PatchEntryMetadata{
                                    .label = "Lua script commit",
                                    .asm_source = std::nullopt,
                                };
                            }
                            ++edit_revision_;
                        }
                    }
                }
            }

            if (patch_ok) {
                const auto& staged_summary = outcome.script_result.staged_summary;
                if (staged_summary.bookmarks_modified) {
                    std::map<std::uint64_t, std::pair<std::string, std::string>> preserved_va_meta;
                    for (const Bookmark& existing : bookmarks_) {
                        if (!existing.is_file_offset) {
                            preserved_va_meta.emplace(existing.address,
                                                      std::make_pair(existing.category, existing.note));
                        }
                    }
                    std::erase_if(bookmarks_, [](const Bookmark& b) {
                        return !b.is_file_offset;
                    });
                    for (const peelf::ScriptBookmark& wbm :
                         outcome.committed_workspace.bookmarks()) {
                        std::string category = "Script";
                        std::string note{};
                        if (const auto it = preserved_va_meta.find(wbm.virtual_address);
                            it != preserved_va_meta.end()) {
                            category = it->second.first;
                            note = it->second.second;
                        }
                        add_or_update_bookmark(Bookmark{
                            .address = wbm.virtual_address,
                            .is_file_offset = false,
                            .label = wbm.label,
                            .category = std::move(category),
                            .note = std::move(note),
                        });
                    }
                    ++bookmark_revision_;
                }
                if (staged_summary.bookmarks_modified ||
                    !staged_summary.staged_labels.empty() ||
                    !staged_summary.staged_comments.empty()) {
                    ++annotation_revision_;
                }
                outcome.mutations_applied_to_model = true;
            } else {
                outcome.status = AsyncScriptStatus::Failed;
            }
        }

        last_script_outcome_ = outcome;
        return outcome;
    }

} // namespace viewer
