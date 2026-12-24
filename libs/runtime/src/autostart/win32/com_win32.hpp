#pragma once
#ifdef _WIN32

#include "win32_text.hpp"

#include <objbase.h>
#include <oleauto.h>

#include <string>

namespace peelf::autostart {

/// COM for the current thread while it lives.
class ComSession {
  public:
    ComSession() noexcept : status_(::CoInitializeEx(nullptr, COINIT_MULTITHREADED)) {}
    ~ComSession() {
        if (SUCCEEDED(status_)) {
            ::CoUninitialize();
        }
    }
    ComSession(const ComSession&) = delete;
    ComSession& operator=(const ComSession&) = delete;
    ComSession(ComSession&&) = delete;
    ComSession& operator=(ComSession&&) = delete;

  private:
    HRESULT status_;
};

template <class T> class ComPointer {
  public:
    ComPointer() noexcept = default;
    ~ComPointer() { reset(); }
    ComPointer(const ComPointer&) = delete;
    ComPointer& operator=(const ComPointer&) = delete;
    ComPointer(ComPointer&&) = delete;
    ComPointer& operator=(ComPointer&&) = delete;

    /// For a function that returns the object.
    [[nodiscard]] T** put() noexcept {
        reset();
        return &object_;
    }
    template <class U> [[nodiscard]] bool query(U* from) noexcept {
        return SUCCEEDED(from->QueryInterface(__uuidof(T), reinterpret_cast<void**>(put())));
    }
    [[nodiscard]] T* get() const noexcept { return object_; }
    T* operator->() const noexcept { return object_; }
    [[nodiscard]] explicit operator bool() const noexcept { return object_ != nullptr; }

  private:
    void reset() noexcept {
        if (object_ != nullptr) {
            object_->Release();
            object_ = nullptr;
        }
    }
    T* object_{};
};

/// A text of COM.
class ComText {
  public:
    ComText() noexcept = default;
    explicit ComText(const wchar_t* text) : text_(::SysAllocString(text)) {}
    ~ComText() { ::SysFreeString(text_); }
    ComText(const ComText&) = delete;
    ComText& operator=(const ComText&) = delete;
    ComText(ComText&&) = delete;
    ComText& operator=(ComText&&) = delete;

    [[nodiscard]] BSTR* put() noexcept {
        ::SysFreeString(text_);
        text_ = nullptr;
        return &text_;
    }
    [[nodiscard]] BSTR get() const noexcept { return text_; }
    [[nodiscard]] std::string text() const {
        return text_ == nullptr ? std::string{} : utf8({text_, ::SysStringLen(text_)});
    }

  private:
    BSTR text_{};
};

} // namespace peelf::autostart
#endif
