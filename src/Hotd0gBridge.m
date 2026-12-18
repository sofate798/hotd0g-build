/**
 * Hotd0gBridge.m — 把 hotd0g 的 C API 接到 WebView
 *
 * 设计原则：
 *   1. 自动安装：+load 里挂钩，不需要改 App 主程序源码
 *   2. 只在检测到 WKWebView 时才激活，避免影响非 WebView 场景
 *   3. 全部操作有超时保护，避免 XPC 卡死拖住主线程
 *   4. 结果统一 JSON 化，JS 侧一个入口取走
 */

#import "Hotd0gBridge.h"
#import "Hotd0gShim.h"
#import <objc/runtime.h>
#import <pthread.h>

static NSString *const kHandlerName = @"hotd0g";

#pragma mark - 结果封装

static NSString *JSONFrom(NSDictionary *d) {
    if (!d) return @"{\"ok\":false,\"error\":\"null-result\"}";
    // NSData 不能直接序列化，转 base64
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    for (id k in d) {
        id v = d[k];
        if ([v isKindOfClass:[NSData class]]) {
            out[k] = [((NSData *)v) base64EncodedStringWithOptions:0];
        } else if ([v isKindOfClass:[NSArray class]] || [v isKindOfClass:[NSDictionary class]]
                   || [v isKindOfClass:[NSString class]] || [v isKindOfClass:[NSNumber class]]) {
            out[k] = v;
        } else if (v == [NSNull null]) {
            out[k] = v;
        } else {
            out[k] = [v description];
        }
    }
    NSData *j = [NSJSONSerialization dataWithJSONObject:out options:0 error:nil];
    if (!j) return @"{\"ok\":false,\"error\":\"serialize-failed\"}";
    return [[NSString alloc] initWithData:j encoding:NSUTF8StringEncoding];
}

#pragma mark - 命令分派

/// 把路径规整成 hotd0g 认识的绝对私有路径
static NSString *Normalize(NSString *p) {
    if (!p || ![p isKindOfClass:[NSString class]] || p.length == 0) return nil;
    if ([p hasPrefix:@"/var/"]) return [@"/private" stringByAppendingString:p];
    return p;
}

/// 根据目标路径自动选路：
///   /var/mobile/Containers 或 /var/mobile/Media → photos_grant
///   /var/mobile/Library 或其他                   → fid_grant
///   fallback                                    → 直接 grant
static NSDictionary *GrantFor(NSString *path) {
    NSString *n = Normalize(path);
    if (!n) return @{ @"ok": @NO, @"error": @"bad-path" };

    NSDictionary *r = nil;
    if ([n hasPrefix:@"/private/var/mobile/Containers/"] ||
        [n hasPrefix:@"/private/var/mobile/Media"]) {
        r = hd_photos_grant(n);
        if (r && [r[@"ok"] boolValue]) return r;
    }
    if ([n hasPrefix:@"/private/var/mobile/Library"]) {
        r = hd_fid_grant(n);
        if (r && [r[@"ok"] boolValue]) return r;
    }
    r = hd_grant(n);
    if (r && [r[@"ok"] boolValue]) return r;

    // 都失败时返回最接近的那次结果，便于 JS 侧看错误
    return r ?: @{ @"ok": @NO, @"error": @"grant-failed" };
}

NSString *hd_bridge_dispatch(NSString *cmdJson) {
    @autoreleasepool {
        NSData *d = [cmdJson dataUsingEncoding:NSUTF8StringEncoding];
        NSDictionary *req = d ? [NSJSONSerialization JSONObjectWithData:d options:0 error:nil] : nil;
        if (![req isKindOfClass:[NSDictionary class]])
            return @"{\"ok\":false,\"error\":\"bad-json\"}";

        NSString *cmd = req[@"cmd"] ?: @"";
        NSString *path = req[@"path"] ?: @"";

        if ([cmd isEqualToString:@"connect"]) {
            return JSONFrom(hd_connect());
        }
        if ([cmd isEqualToString:@"identity"]) {
            return JSONFrom(hd_identity());
        }
        if ([cmd isEqualToString:@"grant"]) {
            return JSONFrom(GrantFor(path));
        }
        if ([cmd isEqualToString:@"status"]) {
            NSDictionary *g = GrantFor(path);
            if (![g[@"ok"] boolValue]) return JSONFrom(g);
            NSString *resolved = g[@"url"] ?: g[@"resolved"] ?: path;
            return JSONFrom(hd_status(resolved));
        }
        if ([cmd isEqualToString:@"list"]) {
            NSDictionary *g = GrantFor(path);
            if (![g[@"ok"] boolValue]) return JSONFrom(g);
            NSString *resolved = g[@"url"] ?: g[@"resolved"] ?: path;
            NSMutableDictionary *out = [NSMutableDictionary dictionaryWithDictionary:hd_list(resolved)];
            out[@"grantToken"] = g[@"tokenClass"] ?: @"unknown";
            return JSONFrom(out);
        }
        if ([cmd isEqualToString:@"read"]) {
            NSDictionary *g = GrantFor(path);
            if (![g[@"ok"] boolValue]) return JSONFrom(g);
            NSString *resolved = g[@"url"] ?: g[@"resolved"] ?: path;
            unsigned long long off = [req[@"offset"] unsignedLongLongValue];
            unsigned long long max = [req[@"max"] unsignedLongLongValue];
            if (max == 0) max = 256 * 1024;
            return JSONFrom(hd_read(resolved, off, max));
        }
        if ([cmd isEqualToString:@"sweep"]) {
            unsigned long long n = [req[@"maxInodes"] unsignedLongLongValue];
            double secs = [req[@"seconds"] doubleValue];
            if (n == 0) n = 4096;
            if (secs <= 0) secs = 3.0;
            extern NSDictionary *hd_inode_sweep(unsigned long long, double);
            return JSONFrom(hd_inode_sweep(n, secs));
        }
        return @"{\"ok\":false,\"error\":\"unknown-cmd\"}";
    }
}

#pragma mark - WKScriptMessageHandler

@interface HDMessageHandler : NSObject <WKScriptMessageHandler>
@end

@implementation HDMessageHandler
- (void)userContentController:(WKUserContentController *)ucc
      didReceiveScriptMessage:(WKScriptMessage *)msg {
    @autoreleasepool {
        id body = msg.body;
        NSString *json = nil;
        if ([body isKindOfClass:[NSString class]]) {
            json = body;
        } else if ([body isKindOfClass:[NSDictionary class]]) {
            NSData *d = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
            json = d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : nil;
        }
        if (!json) return;

        NSString *res = hd_bridge_dispatch(json);
        if (!res) res = @"{\"ok\":false,\"error\":\"null\"}";

        /* 回填到 JS：结果可能含任意字符（路径、二进制转 base64），
           直接拼字符串会炸转义。这里把结果先 base64，再在 JS 侧解码，
           彻底绕开引号/换行/反斜杠的转义问题。 */
        NSData *resData = [res dataUsingEncoding:NSUTF8StringEncoding];
        NSString *b64 = [resData base64EncodedStringWithOptions:0];

        /* 用单个 @"..." 字面量，b64 是纯 ASCII（A-Za-z0-9+/=），
           不会引入引号或反斜杠，拼接安全。 */
        NSString *js = [NSString stringWithFormat:
            @"(function(){try{"
            "var s=atob(\"%@\");"
            "var u=new Uint8Array(s.length);"
            "for(var i=0;i<s.length;i++){u[i]=s.charCodeAt(i);}"
            "var t=new TextDecoder('utf-8').decode(u);"
            "window.__HOTD0G_RESULT__=JSON.parse(t);"
            "}catch(e){"
            "window.__HOTD0G_RESULT__={ok:false,error:('decode:'+e.message)};"
            "}})();",
            b64];

        WKWebView *wv = msg.webView;
        dispatch_async(dispatch_get_main_queue(), ^{
            [wv evaluateJavaScript:js completionHandler:nil];
        });
    }
}

@end

#pragma mark - 注入

static HDMessageHandler *gHandler = nil;

/// 给任意 WKWebView 挂上 hotd0g 消息通道
static void HookWebView(Class wkCls) {
    if (!wkCls) return;

    // 在 WKWebView 的指定初始化器之后挂 handler
    SEL sel = NSSelectorFromString(@"initWithFrame:configuration:");
    Method m = class_getInstanceMethod(wkCls, sel);
    if (!m) return;

    IMP orig = method_getImplementation(m);
    __block IMP origImp = orig;

    IMP newImp = imp_implementationWithBlock(^id(id self, CGRect frame, WKWebViewConfiguration *cfg) {
        id (*fp)(id, SEL, CGRect, WKWebViewConfiguration *) = (void *)origImp;
        id wv = fp(self, sel, frame, cfg);

        @try {
            if (wv && cfg) {
                if (!gHandler) gHandler = [HDMessageHandler new];
                WKUserContentController *ucc = cfg.userContentController;
                if (!ucc) {
                    ucc = [WKUserContentController new];
                    cfg.userContentController = ucc;
                }
                /* 幂等保护：addScriptMessageHandler:name: 对同名重复注册会抛
                   NSInvalidArgumentException（"already has a handler"）。
                   用一个静态 set 记录已挂过 handler 的 controller，避免二次注入。 */
                static NSHashTable *gHookedControllers = nil;
                static dispatch_once_t onceT;
                dispatch_once(&onceT, ^{
                    gHookedControllers = [NSHashTable weakObjectsHashTable];
                });
                BOOL exists = NO;
                if (![gHookedControllers containsObject:ucc]) {
                    @try {
                        [ucc addScriptMessageHandler:gHandler name:kHandlerName];
                        [gHookedControllers addObject:ucc];
                        exists = YES;
                    } @catch (NSException *e) {
                        NSLog(@"[hotd0g-bridge] addScriptMessageHandler failed: %@", e.reason);
                        exists = NO;
                    }
                }

                if (exists) {
                    // 注入 JS 侧 SDK
                    NSString *sdk =
                    @"(function(){"
                    @"if(window.hotd0g)return;"
                    @"function call(payload){"
                    @"  return new Promise(function(res,rej){"
                    @"    try{"
                    @"      window.__HOTD0G_RESULT__=null;"
                    @"      window.webkit.messageHandlers."
                    @"hotd0g.postMessage(payload);"
                    @"      var t=setInterval(function(){"
                    @"        if(window.__HOTD0G_RESULT__){clearInterval(t);res(window.__HOTD0G_RESULT__);}"
                    @"      },50);"
                    @"      setTimeout(function(){clearInterval(t);if(!window.__HOTD0G_RESULT__)rej(new Error('timeout'));},8000);"
                    @"    }catch(e){rej(e);}"
                    @"  });"
                    @"}"
                    @"window.hotd0g={"
                    @"  connect:function(){return call({cmd:'connect'});},"
                    @"  identity:function(){return call({cmd:'identity'});},"
                    @"  grant:function(p){return call({cmd:'grant',path:p});},"
                    @"  status:function(p){return call({cmd:'status',path:p});},"
                    @"  list:function(p){return call({cmd:'list',path:p});},"
                    @"  read:function(p,o,m){return call({cmd:'read',path:p,offset:o||0,max:m||0});}"
                    @"};"
                    @"})();";
                    WKUserScript *us = [[WKUserScript alloc]
                        initWithSource:sdk
                        injectionTime:WKUserScriptInjectionTimeAtDocumentStart
                        forMainFrameOnly:NO];
                    [ucc addUserScript:us];
                }
            }
        } @catch (NSException *e) {
            NSLog(@"[hotd0g-bridge] hook failed: %@", e);
        }
        return wv;
    });

    method_setImplementation(m, newImp);
    NSLog(@"[hotd0g-bridge] WKWebView hooked");
}

#pragma mark - 安装

void hd_bridge_install(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        @autoreleasepool {
            hd_set_logger(^(NSString *line) {
                NSLog(@"[hotd0g] %@", line);
            });

            Class wk = NSClassFromString(@"WKWebView");
            if (wk) {
                HookWebView(wk);
            } else {
                // WebKit 还没加载，等一会儿再试
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                               dispatch_get_main_queue(), ^{
                    Class wk2 = NSClassFromString(@"WKWebView");
                    if (wk2) HookWebView(wk2);
                });
            }

            // 后台预热 XPC 连接（不阻塞启动）
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                @try {
                    NSDictionary *c = hd_connect();
                    NSLog(@"[hotd0g-bridge] prewarm connect: %@", c[@"control"] ?: c[@"error"]);
                } @catch (NSException *e) {}
            });
        }
    });
}

#pragma mark - 自动安装

__attribute__((constructor))
static void Hotd0gBridgeAutoInstall(void) {
    @autoreleasepool {
        // 延迟到主 runloop，避免与 dyld 初始化抢锁
        dispatch_async(dispatch_get_main_queue(), ^{
            hd_bridge_install();
        });
    }
}
