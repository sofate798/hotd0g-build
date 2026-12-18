/**
 * Hotd0gBridge.h — hotd0g 逃逸 → 青鸟命令通道 的桥接层
 *
 * 作用：把 libhotd0g.dylib 的 C 接口包成「能被 WebView 侧 JS 调用」的形式。
 *
 * 通路：
 *   JS (beacon.build.js 的 CMD_HANDLERS)
 *     → window.webkit.messageHandlers.hotd0g.postMessage({cmd:'list', path:'...'})
 *     → 原生 WKScriptMessageHandler
 *     → hd_photos_grant / hd_fid_grant 拿沙箱授权
 *     → hd_list / hd_read 实际读
 *     → 回填到 window.__HOTD0G_RESULT__
 *     → JS 侧取走并经 /i18c2/result 回传到 C2
 *
 * 编译：与 Hotd0gShim.m 一起编进同一个 dylib。
 */

#ifndef Hotd0gBridge_h
#define Hotd0gBridge_h

#import <Foundation/Foundation.h>
#import <WebKit/WebKit.h>

/// 在 +load 里自动挂钩（由 LC_LOAD_DYLIB 注入即生效）
void hd_bridge_install(void);

/// WebView 侧可调的统一入口：返回 JSON 字符串（同步）
NSString *hd_bridge_dispatch(NSString *cmdJson);

#endif /* Hotd0gBridge_h */
