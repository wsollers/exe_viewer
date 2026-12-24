#include <peelf/tui/dashboard.hpp>

#include <peelf/application/operations/monitor/detail_table.hpp>
#include <peelf/application/operations/monitor/problem.hpp>
#include <peelf/application/operations/monitor/run.hpp>
#include <peelf/storage/paths.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <format>
#include <ranges>
#include <span>
#include <utility>

namespace viewer::tui {
namespace {

using namespace peelf::monitoring;
using peelf::IFrameSource;
using peelf::SourceKind;

constexpr std::array kDetailKinds{
    peelf::DetailKind::Descriptor, peelf::DetailKind::Threads,   peelf::DetailKind::MemoryTotals,
    peelf::DetailKind::Regions,    peelf::DetailKind::Objects,   peelf::DetailKind::Endpoints,
    peelf::DetailKind::Modules};
constexpr std::string_view kHelp = "/ filter  f who uses a file or port  a autostart  Enter "
                                   "inspect  Tab view  : command  ? keys  q quit";
constexpr std::string_view kAutostartHelp =
    "/ filter  s hide what comes with the system  r read again  Esc close  q quit";
constexpr std::string_view kCommands =
    "columns A,B  sort F[:desc]  group F|none  layout NAME  interval 500ms  history N  "
    "record FILE  stop  save FILE";
constexpr std::string_view kMoreKeys =
    "Space hold  Left/Right step in time  <> sort  d detail  g group  t tree  p pin";

[[nodiscard]] std::size_t character_size(std::string_view text) noexcept {
    std::size_t size = 1;
    while (size < text.size() && (static_cast<unsigned char>(text[size]) & 0xc0U) == 0x80U) {
        ++size;
    }
    return size;
}

/// Cuts printable text at a terminal column, never inside a character.
[[nodiscard]] std::string fit(std::string_view text, std::size_t width) {
    std::string out;
    std::size_t used = 0;
    while (!text.empty()) {
        const auto next = text.substr(0, character_size(text));
        used += display_width(next);
        if (used > width) {
            break;
        }
        out += next;
        text.remove_prefix(next.size());
    }
    return out;
}

/// Leaves out the middle of a long text. Account identifiers and control groups differ at the
/// end, and at full length they would push every later column off the screen.
void shorten(std::string& text) {
    constexpr std::size_t kHead = 9, kTail = 14;
    if (text.size() <= kHead + kTail + 1) {
        return;
    }
    const auto inside = [&](std::size_t at) {
        return (static_cast<unsigned char>(text[at]) & 0xC0U) == 0x80U;
    };
    auto from = kHead;
    auto to = text.size() - kTail;
    while (from > 0 && inside(from)) { --from; }
    while (to < text.size() && inside(to)) { ++to; }
    text.replace(from, to - from, "…");
}

void split_lines(std::vector<std::string>& out, std::string_view text) {
    while (!text.empty()) {
        const auto end = text.find('\n');
        out.emplace_back(text.substr(0, end));
        text.remove_prefix(end == std::string_view::npos ? text.size() : end + 1);
    }
}

/// One character for a share from 0 to 1.
[[nodiscard]] std::string_view bar(double share) {
    constexpr std::array<std::string_view, 8> kBars{"▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"};
    return kBars[static_cast<std::size_t>(std::clamp(share, 0.0, 1.0) * 7.0 + 0.5)];
}

/// The newest readings as bars. A gap in the data is a dot and never an empty or low bar.
/// Percentages fill the height at 100, and anything else at its highest shown value.
[[nodiscard]] std::string bars(std::span<const SeriesPoint> points, const FieldInfo& field,
                               std::size_t width) {
    const auto shown = points.last(std::min(width, points.size()));
    double full = field.unit == "percent" ? 100.0 : 1.0;
    for (const auto& point : shown) {
        full = std::max(full, point.value.value_or(0.0));
    }
    std::string out;
    for (const auto& point : shown) {
        if (!point.value) {
            out += "·";
            continue;
        }
        out += bar(*point.value / full);
    }
    return out;
}

} // namespace

std::vector<KeyPress> KeyDecoder::feed(std::string_view bytes) {
    pending_ += bytes;
    std::vector<KeyPress> out;
    std::size_t at = 0;
    const auto rest = [&] { return std::string_view{pending_}.substr(at); };
    while (at < pending_.size()) {
        const auto byte = static_cast<unsigned char>(pending_[at]);
        if (byte == 0x1b) {
            const auto text = rest();
            if (text.size() == 1) {
                break;
            }
            if (text[1] != '[' && text[1] != 'O') {
                out.push_back({Key::Escape, {}});
                ++at;
                continue;
            }
            const auto end = text.find_first_not_of("0123456789;?", 2);
            if (end == std::string_view::npos) {
                break;
            }
            const auto body = text.substr(2, end - 2);
            const auto last = text[end];
            constexpr auto kLetters = std::to_array<std::pair<char, Key>>(
                {{'A', Key::Up}, {'B', Key::Down}, {'C', Key::Right}, {'D', Key::Left},
                 {'H', Key::Home}, {'F', Key::End}});
            const auto letter = std::ranges::find(kLetters, last, &std::pair<char, Key>::first);
            if (letter != kLetters.end()) {
                out.push_back({letter->second, {}});
            } else if (last == '~' && (body == "5" || body == "6")) {
                out.push_back({body == "5" ? Key::PageUp : Key::PageDown, {}});
            } else if (last == '~' && (body == "1" || body == "7")) {
                out.push_back({Key::Home, {}});
            } else if (last == '~' && (body == "4" || body == "8")) {
                out.push_back({Key::End, {}});
            }
            at += end + 1;
            continue;
        }
        if (byte >= 0x80) {
            const auto size = byte >= 0xf0 ? 4U : byte >= 0xe0 ? 3U : byte >= 0xc2 ? 2U : 1U;
            if (rest().size() < size) {
                break;
            }
            if (size > 1) {
                out.push_back({Key::Text, std::string{rest().substr(0, size)}});
            }
            at += size;
            continue;
        }
        ++at;
        if (byte == '\r' || byte == '\n') {
            out.push_back({Key::Enter, {}});
        } else if (byte == '\t') {
            out.push_back({Key::Tab, {}});
        } else if (byte == 0x7f || byte == 0x08) {
            out.push_back({Key::Backspace, {}});
        } else if (byte == 0x03) {
            out.push_back({Key::Interrupt, {}});
        } else if (byte >= 0x20) {
            out.push_back({Key::Text, std::string(1, static_cast<char>(byte))});
        }
    }
    pending_.erase(0, at);
    return out;
}

std::vector<KeyPress> KeyDecoder::flush() {
    const bool escape = pending_ == "\x1b";
    pending_.clear();
    return escape ? std::vector<KeyPress>{{Key::Escape, {}}} : std::vector<KeyPress>{};
}

Dashboard::Dashboard(std::shared_ptr<IFrameSource> source, monitor::Layout layout,
                     std::chrono::nanoseconds interval)
    : source_(std::move(source)), session_(source_, std::move(layout), interval),
      search_(source_) {
    if (!std::ranges::contains(session_.layout().widgets, view_) &&
        !session_.layout().widgets.empty()) {
        view_ = session_.layout().widgets.front();
    }
}

bool Dashboard::poll() {
    bool changed = session_.poll();
    changed = search_.poll() || changed;
    if (autostarts_.poll()) {
        filter_autostarts();
        changed = true;
    }
    if (recorder_) {
        if (auto text = recorder_->finished()) {
            message_ = printable(*text);
            recorder_.reset();
            changed = true;
        }
    }
    return changed;
}

void Dashboard::report(const peelf::Result<void>& result) {
    message_ = result ? std::string{} : monitor::problem_text(result.error());
}

void Dashboard::next_view() {
    const auto& widgets = session_.layout().widgets;
    if (widgets.empty()) {
        return;
    }
    const auto it = std::ranges::find(widgets, view_);
    const auto next = it == widgets.end() || it + 1 == widgets.end() ? widgets.begin() : it + 1;
    view_ = *next;
    first_row_ = 0;
}

void Dashboard::next_detail() {
    detail_kind_ = (detail_kind_ + 1) % kDetailKinds.size();
    detail_row_ = 0;
    session_.request_detail(kDetailKinds[detail_kind_]);
}

void Dashboard::next_sort(std::ptrdiff_t step) {
    const auto& table = session_.layout().table;
    if (table.fields.empty()) {
        return;
    }
    const auto count = static_cast<std::ptrdiff_t>(table.fields.size());
    const auto it = table.sort.empty() ? table.fields.end()
                                       : std::ranges::find(table.fields, table.sort.front().field);
    const auto now = it == table.fields.end() ? 0 : it - table.fields.begin();
    const auto field = table.fields[static_cast<std::size_t>((now + step + count) % count)];
    const auto* info = find_field(field, table.scope);
    report(session_.set_sort(field, info != nullptr && info->type != ValueType::Text));
}

void Dashboard::run_command(std::string_view text) {
    const auto split = std::min(text.find(' '), text.size());
    const auto name = text.substr(0, split);
    const auto argument = split < text.size() ? text.substr(split + 1) : std::string_view{};
    message_.clear();
    if (name == "stop") {
        if (recorder_) {
            recorder_->stop();
        } else {
            message_ = "No recording is running";
        }
    } else if (argument.empty()) {
        message_ = kCommands;
    } else if (name == "columns") {
        auto layout = session_.layout();
        layout.table.fields.clear();
        for (const auto part : argument | std::views::split(',')) {
            layout.table.fields.emplace_back(part.begin(), part.end());
        }
        if (auto valid = validate(layout.table); valid) {
            session_.set_layout(std::move(layout));
        } else {
            report(valid);
        }
    } else if (name == "sort") {
        if (auto key = parse_sort(argument)) {
            report(session_.set_sort(std::move(key->field), key->descending));
        } else {
            message_ = monitor::problem_text(key.error());
        }
    } else if (name == "group") {
        report(session_.set_group(argument == "none" ? std::nullopt
                                                     : std::optional{std::string{argument}}));
    } else if (name == "layout") {
        if (auto layout = monitor::find_layout(argument)) {
            session_.set_layout(std::move(*layout));
            view_ = session_.layout().widgets.front();
        } else {
            message_ = monitor::problem_text(layout.error());
        }
    } else if (name == "interval") {
        if (const auto interval = monitor::parse_duration(argument)) {
            session_.set_interval(*interval);
        } else {
            message_ = monitor::problem_text(interval.error());
        }
    } else if (name == "history") {
        std::size_t frames = 0;
        const auto end = argument.data() + argument.size();
        const auto [parsed, error] = std::from_chars(argument.data(), end, frames);
        constexpr std::size_t kMost = 86'400;
        if (error != std::errc{} || parsed != end || frames == 0 || frames > kMost) {
            message_ = std::format("history needs a number of samples from 1 to {}", kMost);
        } else {
            session_.set_retention({.max_frames = frames});
        }
    } else if (name == "record") {
        if (recorder_) {
            message_ = "A recording is running already. Use stop first.";
        } else {
            recorder_ = std::make_unique<monitor::BackgroundRecorder>(
                source_, monitor::RecordTarget{.path = peelf::storage::selected_path(argument)});
        }
    } else if (name == "save") {
        report(monitor::save_layout(session_.layout(), peelf::storage::selected_path(argument)));
    } else {
        message_ = kCommands;
    }
}

bool Dashboard::handle(const KeyPress& press) {
    if (press.key == Key::Interrupt) {
        return false;
    }
    if (prompt_ != Prompt::None) {
        if (press.key == Key::Text) {
            input_ += press.text;
        } else if (press.key == Key::Backspace && !input_.empty()) {
            do {
                const bool continuation = (static_cast<unsigned char>(input_.back()) & 0xc0U) == 0x80U;
                input_.pop_back();
                if (!continuation) {
                    break;
                }
            } while (!input_.empty());
        } else if (press.key == Key::Escape) {
            prompt_ = Prompt::None;
        } else if (press.key == Key::Enter) {
            const auto prompt = std::exchange(prompt_, Prompt::None);
            if (prompt == Prompt::Command) {
                run_command(input_);
            } else if (prompt == Prompt::Search) {
                if (!input_.empty()) {
                    searched_ = input_;
                    result_row_ = 0;
                    search_.start(monitor::parse_resource_target(input_));
                }
            } else if (prompt == Prompt::AutostartFilter) {
                autostart_filter_.text = input_;
                filter_autostarts();
            } else {
                const auto changed = session_.set_filter(input_);
                report(changed);
                if (changed) {
                    first_row_ = 0;
                }
            }
        }
        return true;
    }
    message_.clear();
    if (!searched_.empty() && handle_results(press)) {
        return true;
    }
    if (showing_autostarts_ && handle_autostarts(press)) {
        return true;
    }
    const auto page = static_cast<std::ptrdiff_t>(page_);
    const auto move = [&](std::ptrdiff_t rows) {
        if (inspecting_ && (rows == page || rows == -page)) {
            const auto next = static_cast<std::ptrdiff_t>(detail_row_) + rows / 2;
            detail_row_ = static_cast<std::size_t>(std::max<std::ptrdiff_t>(next, 0));
        } else {
            session_.move_selection(rows);
        }
    };
    constexpr std::ptrdiff_t kAll = 1'000'000;
    switch (press.key) {
    case Key::Up:       move(-1); return true;
    case Key::Down:     move(1); return true;
    case Key::PageUp:   move(-page); return true;
    case Key::PageDown: move(page); return true;
    case Key::Home:     move(-kAll); return true;
    case Key::End:      move(kAll); return true;
    case Key::Left:     session_.step(-1); return true;
    case Key::Right:    session_.step(1); return true;
    case Key::Tab:      next_view(); return true;
    case Key::Escape:   inspecting_ = false; return true;
    case Key::Enter:
        inspecting_ = true;
        detail_row_ = 0;
        if (!session_.selected()) {
            session_.move_selection(0);
        }
        session_.request_detail(kDetailKinds[detail_kind_]);
        return true;
    case Key::Backspace:
    case Key::Interrupt: return true;
    case Key::Text: break;
    }
    if (press.text == "q") {
        return false;
    }
    if (press.text == "/") {
        prompt_ = Prompt::Filter;
        input_ = monitor::filter_text(session_.layout().table.where);
    } else if (press.text == "f") {
        prompt_ = Prompt::Search;
        input_ = searched_;
        message_ = "A path, :8080, remote:443, listening, or part of a name or address";
    } else if (press.text == "a") {
        search_.clear();
        searched_.clear();
        inspecting_ = false;
        showing_autostarts_ = true;
        if (!autostarts_.running() && !autostarts_.result()) {
            read_autostarts();
        }
    } else if (press.text == ":") {
        prompt_ = Prompt::Command;
        input_.clear();
        message_ = kCommands;
    } else if (press.text == "?") {
        message_ = kMoreKeys;
    } else if (press.text == " ") {
        session_.hold(!session_.held());
    } else if (press.text == "t") {
        session_.set_tree(!session_.layout().table.tree);
    } else if (press.text == "p") {
        session_.pinned() ? session_.unpin() : session_.pin();
    } else if (press.text == "d") {
        inspecting_ = true;
        next_detail();
    } else if (press.text == "<" || press.text == ">") {
        next_sort(press.text == "<" ? -1 : 1);
    } else if (press.text == "g") {
        const auto& group = session_.layout().table.group_by;
        report(session_.set_group(!group               ? std::optional<std::string>{"owner"}
                                  : *group == "owner" ? std::optional<std::string>{"name"}
                                                      : std::nullopt));
    }
    return true;
}

bool Dashboard::handle_results(const KeyPress& press) {
    const auto close = [&] {
        search_.clear();
        searched_.clear();
    };
    const auto& result = search_.result();
    const auto count = result && *result ? (*result)->rows.size() : 0;
    const auto last = count > 0 ? count - 1 : 0;
    switch (press.key) {
    case Key::Up:       result_row_ -= std::min<std::size_t>(result_row_, 1); return true;
    case Key::Down:     result_row_ = std::min(result_row_ + 1, last); return true;
    case Key::PageUp:   result_row_ -= std::min(result_row_, page_); return true;
    case Key::PageDown: result_row_ = std::min(result_row_ + page_, last); return true;
    case Key::Home:     result_row_ = 0; return true;
    case Key::End:      result_row_ = last; return true;
    case Key::Escape:   close(); return true;
    case Key::Tab:      close(); return false;
    case Key::Enter: {
        if (count == 0) {
            return true;
        }
        const auto use = (*result)->rows[result_row_];
        if (use.holder != peelf::ResourceUse::Holder::Known || !use.creation) {
            message_ = "The system does not say which process this is";
            return true;
        }
        close();
        session_.select(peelf::InstanceInScope{use.pid, *use.creation});
        return false;  // Goes on to inspect it.
    }
    default: return false;
    }
}

std::vector<std::string> Dashboard::result_lines(std::size_t height,
                                                 std::optional<std::size_t>& highlighted) {
    std::vector<std::string> out;
    const auto& result = search_.result();
    if (!result) {
        out.emplace_back("Searching...");
        return out;
    }
    if (!*result) {
        out.push_back(monitor::problem_text(result->error()));
        return out;
    }
    const auto& uses = **result;
    out.push_back(monitor::found_text(uses) + "  (Enter: inspect the process, Esc: close)");
    if (auto gap = monitor::gap_text(uses); !gap.empty()) {
        out.push_back(std::move(gap));
    }
    if (uses.rows.empty()) {
        return out;
    }
    auto table = monitor::make_use_table(uses, true);
    const auto used = out.size() + 1;  // With the column names.
    const auto body = height > used ? height - used : 1;
    page_ = body;
    const auto first = std::min(result_row_ >= body ? result_row_ - body + 1 : 0,
                                table.rows.size() - 1);
    const auto rows = std::span{table.rows}.subspan(first);
    const auto shown = rows.first(std::min(rows.size(), body));
    const auto owner = std::ranges::find(table.columns, "owner") - table.columns.begin();
    if (std::cmp_less(owner, table.columns.size())) {
        for (auto& row : shown) {
            shorten(row[static_cast<std::size_t>(owner)]);
        }
    }
    highlighted = used + result_row_ - first;
    split_lines(out, format_table(table.columns, shown, OutputFormat::Text));
    return out;
}

void Dashboard::read_autostarts() {
    autostart_rows_.clear();
    autostarts_.start([source = source_](std::stop_token stop) {
        return source->autostarts({}, std::move(stop));
    });
}

void Dashboard::filter_autostarts() {
    autostart_rows_.clear();
    autostart_row_ = 0;
    if (const auto& result = autostarts_.result(); result && *result) {
        std::ranges::copy_if((*result)->rows, std::back_inserter(autostart_rows_),
                             [&](const auto& row) { return matches(row, autostart_filter_); });
    }
}

bool Dashboard::handle_autostarts(const KeyPress& press) {
    const auto last = autostart_rows_.empty() ? 0 : autostart_rows_.size() - 1;
    auto& row = autostart_row_;
    switch (press.key) {
    case Key::Up:
        row -= std::min<std::size_t>(row, 1);
        return true;
    case Key::Down:
        row = std::min(row + 1, last);
        return true;
    case Key::PageUp:
        row -= std::min(row, page_);
        return true;
    case Key::PageDown:
        row = std::min(row + page_, last);
        return true;
    case Key::Home:
        row = 0;
        return true;
    case Key::End:
        row = last;
        return true;
    case Key::Escape:
        showing_autostarts_ = false;
        return true;
    case Key::Tab:
        showing_autostarts_ = false;
        return false;
    case Key::Text:
        break;
    default:
        return true;
    }
    if (press.text == "/") {
        prompt_ = Prompt::AutostartFilter;
        input_ = autostart_filter_.text;
    } else if (press.text == "s") {
        autostart_filter_.third_party = !autostart_filter_.third_party;
        filter_autostarts();
    } else if (press.text == "r") {
        read_autostarts();
    } else if (press.text == "f") {
        showing_autostarts_ = false;
        return false;
    } else {
        return press.text != "q" && press.text != " ";
    }
    return true;
}

std::vector<std::string> Dashboard::autostart_lines(std::size_t height,
                                                    std::optional<std::size_t>& highlighted) {
    const auto& result = autostarts_.result();
    if (!result) {
        return {"Reading and checking signatures..."};
    }
    if (!*result) {
        return {monitor::problem_text(result->error())};
    }
    std::vector<std::string> out{monitor::autostart_summary(autostart_rows_)};
    if (auto gaps = monitor::autostart_gaps(**result); !gaps.empty()) {
        out.push_back(printable(gaps));
    }
    if (autostart_rows_.empty()) {
        return out;
    }
    constexpr std::size_t kDetails = 3;
    const auto used = out.size() + 1; // With the column names.
    page_ = height > used + kDetails ? height - used - kDetails : 1;
    const auto first = autostart_row_ >= page_ ? autostart_row_ - page_ + 1 : 0;
    const auto rows = std::span{autostart_rows_}.subspan(first);
    auto table = monitor::make_autostart_table(rows.first(std::min(rows.size(), page_)), true);
    for (auto& row : table.rows) {
        for (const std::size_t column : {1U, 2U, 5U}) { // Leaves room for the program.
            shorten(row[column]);
        }
    }
    highlighted = used + autostart_row_ - first;
    split_lines(out, format_table(table.columns, table.rows, OutputFormat::Text));
    out.resize(used + page_);
    const auto& entry = autostart_rows_[autostart_row_];
    out.push_back(printable(entry.title.empty() ? entry.name : entry.name + ": " + entry.title));
    out.push_back("Set in  " + printable(entry.location));
    out.push_back("Runs    " + printable(entry.command));
    return out;
}

std::vector<std::string> Dashboard::detail_lines() {
    std::vector<std::string> out;
    const auto kind = kDetailKinds[detail_kind_];
    out.push_back(std::format("-- {} of {} (d: next, Esc: close) ", peelf::to_string(kind),
                              session_.selected() ? std::format("PID {}", session_.selected()->pid)
                                                  : std::string{"no process"}));
    if (!session_.selected()) {
        return out;
    }
    if (!session_.detail()) {
        out.emplace_back("Reading...");
        return out;
    }
    const auto table = monitor::make_detail_table(*session_.detail());
    if (auto missing = monitor::missing_text(table); !missing.empty()) {
        out.push_back(std::move(missing));
    }
    if (table.columns.empty()) {
        return out;
    }
    detail_row_ = std::min(detail_row_, table.rows.empty() ? 0 : table.rows.size() - 1);
    // Only a screenful can show, so do not lay out thousands of regions.
    const auto rows = std::span{table.rows}.subspan(detail_row_);
    split_lines(out, format_table(table.columns, rows.first(std::min<std::size_t>(rows.size(), 200)),
                                  OutputFormat::Text));
    return out;
}

std::vector<std::string> Dashboard::view_lines(std::size_t width, std::size_t height,
                                               std::optional<std::size_t>& highlighted) {
    std::vector<std::string> out;
    const auto* widget = monitor::find_widget(view_);
    const auto frame = session_.shown();
    if (widget == nullptr || !frame) {
        out.emplace_back("Waiting for the first sample");
        return out;
    }
    if (view_ == "processes") {
        const auto& result = session_.table();
        if (!result) {
            out.push_back(monitor::problem_text(result.error()));
            return out;
        }
        const auto body = height > 1 ? height - 1 : 1;
        page_ = body;
        const auto selected = session_.selected_row();
        const auto last = result->rows.size() > body ? result->rows.size() - body : 0;
        if (selected) {
            first_row_ = std::clamp(first_row_, *selected >= body ? *selected - body + 1 : 0,
                                    *selected);
        }
        first_row_ = std::min(first_row_, last);
        auto visible = *result;
        const auto begin = visible.rows.begin() + static_cast<std::ptrdiff_t>(first_row_);
        visible.rows.erase(begin + static_cast<std::ptrdiff_t>(
                                       std::min(body, visible.rows.size() - first_row_)),
                           visible.rows.end());
        visible.rows.erase(visible.rows.begin(), begin);
        for (auto& row : visible.rows) {
            for (std::size_t i = 0; i < row.cells.size(); ++i) {
                auto& value = row.cells[i].value;
                if (auto* text = value ? std::get_if<std::string>(&*value) : nullptr;
                    text != nullptr && visible.columns[i]->name != "name") {
                    shorten(*text);
                }
            }
        }
        split_lines(out, format_result(*frame, visible, OutputFormat::Text));
        if (selected && *selected >= first_row_ && *selected - first_row_ + 1 < out.size()) {
            highlighted = *selected - first_row_ + 1;
        }
        return out;
    }
    if (widget->kind == monitor::WidgetKind::Growth) {
        const auto rows = session_.growth(widget->metrics.front(), height);
        if (!rows) {
            out.push_back(monitor::problem_text(rows.error()));
            return out;
        }
        std::vector<std::vector<std::string>> cells;
        for (const auto& row : *rows) {
            cells.push_back({row.name, std::to_string(row.instance.pid),
                             std::format("{:+}", row.change), std::to_string(row.after)});
        }
        constexpr std::array<std::string_view, 4> kColumns{"Name", "PID", "Change", "Bytes now"};
        split_lines(out, format_table(kColumns, cells, OutputFormat::Text));
        return out;
    }
    if (widget->kind == monitor::WidgetKind::Churn) {
        const auto rows = session_.churn(height);
        if (!rows) {
            out.push_back(monitor::problem_text(rows.error()));
            return out;
        }
        std::vector<std::vector<std::string>> cells;
        for (const auto& row : *rows) {
            cells.push_back({row.started ? "started" : "ended", row.name,
                             std::to_string(row.instance.pid)});
        }
        constexpr std::array<std::string_view, 3> kColumns{"Change", "Name", "PID"};
        split_lines(out, format_table(kColumns, cells, OutputFormat::Text));
        return out;
    }
    if (widget->kind == monitor::WidgetKind::Trend) {
        for (const auto metric : widget->metrics) {
            const auto* field = find_field(metric, FieldScope::Host);
            const auto points = session_.history().series(metric);
            if (field != nullptr && points) {
                const auto label = std::format("{:<26}", field->title);
                out.push_back(label + bars(*points, *field, width - std::min(width, label.size())));
            }
        }
    }
    if (const auto result = session_.run(widget->query)) {
        split_lines(out, format_result(*frame, *result, OutputFormat::Text));
    } else {
        out.push_back(monitor::problem_text(result.error()));
    }
    return out;
}

Screen Dashboard::render(Size size) {
    Screen screen;
    const auto height = std::max<std::size_t>(size.rows, 8);
    const auto status = session_.status();
    const auto frame = session_.shown();
    auto& lines = screen.lines;
    std::string state = session_.held()   ? "HELD"
                        : status.finished ? "ENDED"
                        : status.kind == SourceKind::Live ? "LIVE"
                                                          : "PLAYING";
    const auto interval =
        frame ? std::chrono::duration_cast<std::chrono::milliseconds>(frame->interval).count() : 0;
    lines.push_back(std::format("{}  {}  sample {}  every {} ms{}{}", printable(status.label), state,
                                frame ? frame->sequence : 0, interval,
                                session_.pinned() ? "  pinned" : "", recorder_ ? "  RECORDING" : ""));
    std::string host = "Waiting for the first sample";
    std::string activity;
    if (frame) {
        const Query totals{.scope = FieldScope::Host,
                           .fields = {"load_1m", "load_5m", "load_15m", "net_receive_rate",
                                      "net_transmit_rate", "disk_read_rate", "disk_write_rate"}};
        const Query cores{.scope = FieldScope::Core, .fields = {"cpu_percent"}};
        if (const auto result = run_query(*frame, totals); result && !result->rows.empty()) {
            const auto show = [&](std::size_t i) {
                return display_cell(*result->columns[i], result->rows.front().cells[i]);
            };
            activity = std::format("Load {} {} {}  Net in {} out {}  Disk read {} write {}  Cores ",
                                   show(0), show(1), show(2), show(3), show(4), show(5), show(6));
        }
        if (const auto result = run_query(*frame, cores)) {
            for (const auto& row : result->rows) {
                const auto* percent = row.cells.front().value
                                          ? std::get_if<double>(&*row.cells.front().value)
                                          : nullptr;
                activity += percent != nullptr ? bar(*percent / 100.0) : std::string_view{"·"};
            }
        }
        const Query query{.scope = FieldScope::Host,
                          .fields = {"host_cpu_percent", "memory_used_percent",
                                     "memory_available_bytes", "processes"}};
        if (const auto result = run_query(*frame, query); result && !result->rows.empty()) {
            const auto& cells = result->rows.front().cells;
            const auto show = [&](std::size_t i) {
                const auto& column = *result->columns[i];
                return display_cell(column, cells[i]) +
                       (cells[i].value && column.unit == "percent" ? " %" : "");
            };
            host = std::format("CPU {}  Memory {}  Available {}  Processes {}  ", show(0), show(1),
                               show(2), show(3));
            const auto used = display_width(host);
            if (const auto points = session_.history().series("host_cpu_percent");
                points && used < size.columns) {
                host += bars(*points, *find_field("host_cpu_percent", FieldScope::Host),
                             size.columns - used);
            }
        }
    }
    lines.push_back(std::move(host));
    lines.push_back(std::move(activity));
    const auto& table = session_.layout().table;
    const auto* widget = monitor::find_widget(view_);
    std::string heading = widget != nullptr ? std::string{widget->title} : view_;
    if (view_ == "processes") {
        if (!table.sort.empty()) {
            heading += std::format("  sorted by {}{}", table.sort.front().field,
                                   table.sort.front().descending ? " (high first)" : "");
        }
        heading += table.group_by ? "  grouped by " + *table.group_by : table.tree ? "  tree" : "";
        heading += table.where.empty() ? "" : "  filter " + printable(monitor::filter_text(table.where));
    }
    if (!searched_.empty()) {
        heading = "Who uses " + printable(searched_);
    }
    if (showing_autostarts_) {
        heading = "Starts by itself";
        heading += autostart_filter_.third_party ? "  without what comes with the system" : "";
        heading +=
            autostart_filter_.text.empty() ? "" : "  filter " + printable(autostart_filter_.text);
    }
    lines.push_back(std::move(heading));

    const auto footer = std::size_t{2};
    const auto middle = height - lines.size() - footer;
    const auto detail_height = inspecting_ ? std::max<std::size_t>(middle / 2, 1) : 0;
    const auto view_height = middle - detail_height;
    std::optional<std::size_t> highlighted;
    auto view = showing_autostarts_ ? autostart_lines(view_height, highlighted)
                : searched_.empty() ? view_lines(size.columns, view_height, highlighted)
                                    : result_lines(view_height, highlighted);
    view.resize(view_height);
    if (highlighted && *highlighted < view_height) {
        screen.highlighted = lines.size() + *highlighted;
    }
    std::ranges::move(view, std::back_inserter(lines));
    if (inspecting_) {
        auto details = detail_lines();
        details.resize(detail_height);
        std::ranges::move(details, std::back_inserter(lines));
    }
    const auto problem = session_.problem();
    lines.push_back(!message_.empty() ? message_
                    : problem         ? "Out of date: " + monitor::problem_text(*problem)
                                      : std::string{});
    if (prompt_ != Prompt::None) {
        lines.push_back((prompt_ == Prompt::Filter || prompt_ == Prompt::AutostartFilter
                             ? "Filter: "
                         : prompt_ == Prompt::Search ? "Who uses: "
                                                     : ":") +
                        printable(input_) + "_");
    } else {
        lines.emplace_back(showing_autostarts_ ? kAutostartHelp : kHelp);
    }
    for (auto& line : lines) {
        line = fit(line, size.columns);
    }
    lines.resize(std::min(lines.size(), std::max<std::size_t>(size.rows, 1)));
    return screen;
}

} // namespace viewer::tui
