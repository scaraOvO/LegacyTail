#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import "lt_socket.h"

static NSString * const socketPath = @"/var/run/legacytail-control.sock";
static NSString *StringValue(id v) { return [v isKindOfClass:[NSString class]] ? v : nil; }
static NSString *Field(NSDictionary *d, NSString *key) { return StringValue([d objectForKey:key]); }
static BOOL TrueValue(id v) { return [v isKindOfClass:[NSNumber class]] && [v boolValue]; }
static NSString *Shown(NSString *v) { return [v length] ? v : @"—"; }
static NSDictionary *Request(NSString *command) {
    char *buf = malloc(262144); char error[128];
    if (!buf) return [NSDictionary dictionaryWithObjectsAndKeys:@NO,@"ok",@"unavailable",@"state",@"Unable to allocate response buffer",@"message",nil];
    int result = lt_request([socketPath UTF8String],[command UTF8String],buf,262144,error,sizeof(error));
    if (result) { NSString *e = [NSString stringWithUTF8String:error]; free(buf); return [NSDictionary dictionaryWithObjectsAndKeys:@NO,@"ok",@"unavailable",@"state",e ?: @"Service unavailable",@"message",nil]; }
    NSData *data = [NSData dataWithBytes:buf length:strlen(buf)]; free(buf);
    id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if ([json isKindOfClass:[NSDictionary class]] && [StringValue([json objectForKey:@"state"]) length] && [[json objectForKey:@"ok"] isKindOfClass:[NSNumber class]]) return json;
    return [NSDictionary dictionaryWithObjectsAndKeys:@NO,@"ok",@"unavailable",@"state",@"Invalid service response",@"message",nil];
}

@interface LTController : UITableViewController {
    NSDictionary *_snapshot;
    NSArray *_peers;
    NSTimer *_timer;
    BOOL _busy;
    NSString *_pendingCommand;
    UISwitch *_connect;
    UIActivityIndicatorView *_spinner;
}
- (void)request:(NSString *)command;
@end

@implementation LTController
- (void)dealloc { [_snapshot release]; [_peers release]; [_pendingCommand release]; [_timer invalidate]; [_timer release]; [_connect release]; [_spinner release]; [super dealloc]; }
- (void)viewDidLoad {
    [super viewDidLoad]; self.title=@"LegacyTail";
    self.navigationItem.leftBarButtonItem=[[[UIBarButtonItem alloc] initWithTitle:@"Setup" style:UIBarButtonItemStyleBordered target:self action:@selector(setup)] autorelease];
    self.navigationItem.rightBarButtonItem=[[[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(refresh)] autorelease];
    _connect=[[UISwitch alloc] initWithFrame:CGRectMake(0,0,0,0)]; [_connect addTarget:self action:@selector(toggle:) forControlEvents:UIControlEventValueChanged];
    _spinner=[[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleGray];
    self.tableView.rowHeight=48;
    self.tableView.allowsSelection=YES;
}
- (void)setup {
    UIViewController *guide=[[[UIViewController alloc] init] autorelease];
    guide.title=@"Setup";
    UITextView *text=[[[UITextView alloc] initWithFrame:CGRectMake(0,0,320,416)] autorelease];
    text.editable=NO;
    text.font=[UIFont systemFontOfSize:16];
    text.text=@"1. Install LegacyTail 0.6.0 with legacytaild. If the service is unavailable, check legacytailctl status in a root terminal. If an IPA is sandboxed, use the GUI Debian package instead.\n\n2. Sign in or register\nIf already enrolled, skip this step. In the phone’s root terminal run once:\n\nlegacytail register /var/root/legacytail.keys\n\nOpen the printed private link in a trusted modern browser and approve the device. Keep the link and key file private.\n\n3. Connect\nStop any foreground legacytail up session. Return here, refresh and turn VPN on. Connected means the tunnel and relay are ready.\n\n4. Start at boot (root terminal)\nlegacytailctl autostart-on\nlegacytailctl autostart-off\n\nTurning VPN off stops only this session.";
    guide.view=text;
    [self.navigationController pushViewController:guide animated:YES];
}
- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated]; [self refresh];
    if (!_timer) _timer=[[NSTimer scheduledTimerWithTimeInterval:4.0 target:self selector:@selector(tick:) userInfo:nil repeats:YES] retain];
}
- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated]; [_timer invalidate]; [_timer release]; _timer=nil;
}
- (void)tick:(NSTimer *)timer { if ([UIApplication sharedApplication].applicationState==UIApplicationStateActive) [self refresh]; }
- (void)refresh { [self request:@"PEERS"]; }
- (BOOL)runningIntent {
    NSString *state=Field(_snapshot,@"state");
    return TrueValue([_snapshot objectForKey:@"ok"]) && ([state isEqualToString:@"connected"] || [state isEqualToString:@"starting"] || [state isEqualToString:@"retrying"]);
}
- (void)toggle:(UISwitch *)sender { [self request:sender.on ? @"START" : @"STOP"]; }
- (void)request:(NSString *)command {
    if(_busy) return;
    _busy=YES; [_pendingCommand release]; _pendingCommand=[command copy]; _connect.enabled=NO; self.navigationItem.rightBarButtonItem.enabled=NO;
    [_spinner startAnimating];
    [self.tableView reloadData];
    [NSThread detachNewThreadSelector:@selector(work:) toTarget:self withObject:command];
}
- (void)work:(NSString *)command {
    NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
    NSDictionary *d=Request(command);
    if (![command isEqualToString:@"PEERS"] && TrueValue([d objectForKey:@"ok"])) d=Request(@"PEERS");
    [self performSelectorOnMainThread:@selector(apply:) withObject:d waitUntilDone:NO];
    [pool drain];
}
- (void)apply:(NSDictionary *)d {
    [_snapshot release]; _snapshot=[d copy];
    [_peers release]; _peers=nil;
    id peers=[d objectForKey:@"peers"];
    if(TrueValue([d objectForKey:@"ok"]) && [peers isKindOfClass:[NSArray class]]) {
        NSMutableArray *valid=[NSMutableArray array];
        for(id item in peers) if([item isKindOfClass:[NSDictionary class]]) [valid addObject:item];
        _peers=[valid copy];
    }
    _busy=NO; [_pendingCommand release]; _pendingCommand=nil; [_spinner stopAnimating]; self.navigationItem.rightBarButtonItem.enabled=YES;
    [self.tableView reloadData];
}
- (NSString *)displayState {
    NSString *s=Field(_snapshot,@"state");
    if(_busy && [_pendingCommand isEqualToString:@"START"]) return @"Requesting start…";
    if(_busy && [_pendingCommand isEqualToString:@"STOP"]) return @"Requesting stop…";
    if(_busy && !_snapshot) return @"Checking…";
    if(!TrueValue([_snapshot objectForKey:@"ok"])) return [s isEqualToString:@"unavailable"] ? @"Unavailable" : @"Request denied";
    if([s isEqualToString:@"connected"]) return @"Connected";
    if([s isEqualToString:@"starting"]) return @"Connecting…";
    if([s isEqualToString:@"retrying"]) return @"Reconnecting…";
    if([s isEqualToString:@"stopping"]) return @"Stopping…";
    if([s isEqualToString:@"stopped"]) return @"Disconnected";
    if([s isEqualToString:@"error"]) return @"Service error";
    return @"Unknown";
}
- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return 3; }
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if(section==0) return 2;
    if(section==1) return 3;
    return MAX((NSInteger)[_peers count],1);
}
- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    if(section==0) return @"VPN";
    if(section==1) return @"This device";
    return _peers ? [NSString stringWithFormat:@"Tailnet devices (%lu)",(unsigned long)[_peers count]] : @"Tailnet devices";
}
- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if(section==0) {
        NSString *msg=Field(_snapshot,@"message"); if(![msg length]) msg=Field(_snapshot,@"error");
        return [msg length] ? msg : @"Enroll through the root LegacyTail command before connecting. Refresh to check the helper.";
    }
    if(section==1 && TrueValue([_snapshot objectForKey:@"insecureDerp"])) return @"Test DERP TLS identity verification is disabled. WireGuard peer authentication is still required.";
    if(section==2) return @"Observed addresses and routes only. This list does not confirm online status.";
    return nil;
}
- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell=[[[UITableViewCell alloc] initWithStyle:indexPath.section==2 ? UITableViewCellStyleSubtitle : UITableViewCellStyleValue1 reuseIdentifier:nil] autorelease];
    cell.selectionStyle=UITableViewCellSelectionStyleNone;
    NSInteger row=indexPath.row;
    if(indexPath.section==0) {
        if(row==0) {
            cell.textLabel.text=@"VPN";
            NSString *state=Field(_snapshot,@"state");
            _connect.on=[_pendingCommand isEqualToString:@"START"] || (![_pendingCommand isEqualToString:@"STOP"] && [self runningIntent]);
            _connect.enabled=!_busy && _snapshot && TrueValue([_snapshot objectForKey:@"ok"]) && ![state isEqualToString:@"stopping"] && ![state isEqualToString:@"unavailable"];
            cell.accessoryView=_connect;
        } else {
            cell.textLabel.text=@"Status"; cell.detailTextLabel.text=[self displayState];
            if(_busy) cell.accessoryView=_spinner;
            if(!_busy && TrueValue([_snapshot objectForKey:@"ok"]) && [Field(_snapshot,@"state") isEqualToString:@"connected"]) cell.detailTextLabel.textColor=[UIColor colorWithRed:0.1 green:0.45 blue:0.1 alpha:1];
        }
    } else if(indexPath.section==1) {
        if(row==0) {cell.textLabel.text=@"Tailnet IP"; cell.detailTextLabel.text=Shown(Field(_snapshot,@"address"));}
        if(row==1) {cell.textLabel.text=@"Autostart"; id v=[_snapshot objectForKey:@"autostart"]; cell.detailTextLabel.text=[v isKindOfClass:[NSNumber class]] ? (TrueValue(v)?@"On":@"Off") : @"—";}
        if(row==2) {cell.textLabel.text=@"DERP TLS"; id v=[_snapshot objectForKey:@"insecureDerp"]; cell.detailTextLabel.text=[v isKindOfClass:[NSNumber class]] ? (TrueValue(v)?@"Test mode":@"Verified only") : @"—";}
    } else {
        if(![_peers count]) { cell.textLabel.text=_peers ? @"No devices reported" : @"Devices unavailable"; cell.detailTextLabel.text=@""; return cell; }
        NSDictionary *p=[_peers objectAtIndex:row]; NSString *name=Field(p,@"name"), *address=Field(p,@"address"), *route=Field(p,@"route");
        cell.textLabel.text=[name length] ? name : Shown(address);
        NSMutableArray *parts=[NSMutableArray array]; if([name length] && [address length]) [parts addObject:address];
        if([route length]) [parts addObject:route];
        id latency=[p objectForKey:@"latency_ms"];
        if([latency isKindOfClass:[NSNumber class]] && [latency doubleValue]>=0) [parts addObject:[NSString stringWithFormat:@"%.0f ms",[latency doubleValue]]];
        id online=[p objectForKey:@"online"]; if([online isKindOfClass:[NSNumber class]]) [parts addObject:TrueValue(online)?@"Online":@"Offline"];
        cell.detailTextLabel.text=[parts count] ? [parts componentsJoinedByString:@" · "] : @"Route unknown";
        cell.detailTextLabel.adjustsFontSizeToFitWidth=YES;
    }
    return cell;
}
@end

@interface LTDelegate : UIResponder <UIApplicationDelegate> { UIWindow *_window; }
@property(nonatomic,retain) UIWindow *window;
@end
@implementation LTDelegate
@synthesize window=_window;
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    self.window=[[[UIWindow alloc] initWithFrame:[[UIScreen mainScreen] bounds]] autorelease];
    LTController *c=[[[LTController alloc] initWithStyle:UITableViewStyleGrouped] autorelease];
    UINavigationController *nav=[[[UINavigationController alloc] initWithRootViewController:c] autorelease];
    self.window.rootViewController=nav; [self.window makeKeyAndVisible]; return YES;
}
- (void)dealloc { [_window release]; [super dealloc]; }
@end
int main(int argc,char *argv[]) { NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init]; int rc=UIApplicationMain(argc,argv,nil,NSStringFromClass([LTDelegate class])); [pool drain]; return rc; }
