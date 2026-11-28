#import <Cocoa/Cocoa.h>
#import <stdlib.h>

@interface UltiNetMonMenuBarApp : NSObject <NSApplicationDelegate>
@property (strong, nonatomic) NSStatusItem *statusItem;
@property (copy, nonatomic) NSString *projectDir;
@end

@implementation UltiNetMonMenuBarApp

- (void)applicationDidFinishLaunching:(NSNotification *)aNotification {
    // Resolve project directory dynamically
    NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
    NSString *candidate = [bundlePath stringByDeletingLastPathComponent];
    
    NSString *scriptCheck = [candidate stringByAppendingPathComponent:@"vedetta_service.sh"];
    if ([[NSFileManager defaultManager] fileExistsAtPath:scriptCheck]) {
        self.projectDir = candidate;
    } else {
        NSString *home = NSHomeDirectory();
        NSString *saved = [home stringByAppendingPathComponent:@".vedetta_soc_root"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:saved]) {
            NSString *content = [NSString stringWithContentsOfFile:saved encoding:NSUTF8StringEncoding error:nil];
            self.projectDir = [content stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        }
        if (!self.projectDir || ![[NSFileManager defaultManager] fileExistsAtPath:[self.projectDir stringByAppendingPathComponent:@"vedetta_service.sh"]]) {
            self.projectDir = @"/Users/subuhkurniawan/router";
        }
    }

    self.statusItem = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    self.statusItem.button.title = @"🛡️ UltiNetMon";

    [self setupMenu];
}

- (void)setupMenu {
    NSMenu *menu = [[NSMenu alloc] init];

    NSMenuItem *headerItem = [[NSMenuItem alloc] initWithTitle:@"🟢 UltiNetMon SOC v2.8 (Port 7788)" action:nil keyEquivalent:@""];
    [headerItem setEnabled:NO];
    [menu addItem:headerItem];

    [menu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *openItem = [[NSMenuItem alloc] initWithTitle:@"🌐 Buka Dashboard di Browser" action:@selector(openDashboard) keyEquivalent:@"o"];
    [openItem setTarget:self];
    [menu addItem:openItem];

    NSMenuItem *startItem = [[NSMenuItem alloc] initWithTitle:@"▶️ Start Service" action:@selector(startService) keyEquivalent:@""];
    [startItem setTarget:self];
    [menu addItem:startItem];

    NSMenuItem *stopItem = [[NSMenuItem alloc] initWithTitle:@"⏹️ Stop Service" action:@selector(stopService) keyEquivalent:@""];
    [stopItem setTarget:self];
    [menu addItem:stopItem];

    NSMenuItem *restartItem = [[NSMenuItem alloc] initWithTitle:@"🔄 Restart Service" action:@selector(restartService) keyEquivalent:@"r"];
    [restartItem setTarget:self];
    [menu addItem:restartItem];

    [menu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *quitItem = [[NSMenuItem alloc] initWithTitle:@"❌ Keluar Menu Bar" action:@selector(quitApp) keyEquivalent:@"q"];
    [quitItem setTarget:self];
    [menu addItem:quitItem];

    self.statusItem.menu = menu;
}

- (void)openDashboard {
    [[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:@"http://localhost:7788"]];
}

- (void)runServiceCommand:(NSString *)cmd {
    NSString *script = [self.projectDir stringByAppendingPathComponent:@"vedetta_service.sh"];
    NSTask *task = [[NSTask alloc] init];
    task.launchPath = @"/bin/bash";
    task.arguments = @[script, cmd];
    [task launch];
}

- (void)startService {
    [self runServiceCommand:@"start"];
}

- (void)stopService {
    [self runServiceCommand:@"stop"];
}

- (void)restartService {
    [self runServiceCommand:@"restart"];
}

- (void)quitApp {
    [NSApp terminate:nil];
}

@end

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        UltiNetMonMenuBarApp *delegate = [[UltiNetMonMenuBarApp alloc] init];
        app.delegate = delegate;
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        [app run];
    }
    return 0;
}
