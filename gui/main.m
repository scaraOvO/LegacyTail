#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import "lt_socket.h"

static NSString * const socketPath = @"/Library/LegacyTail/control.sock";
static NSString *StringValue(id v) { return [v isKindOfClass:[NSString class]] ? v : nil; }
static NSString *Field(NSDictionary *d, NSString *key) { return StringValue([d objectForKey:key]); }
static BOOL TrueValue(id v) { return [v isKindOfClass:[NSNumber class]] && [v boolValue]; }
static NSString *Shown(NSString *v) { return [v length] ? v : @"—"; }
static NSString *Diagnostic(NSString *name) {
    NSString *path=[@"/Library/LegacyTail" stringByAppendingPathComponent:name];
    NSString *value=[NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL];
    return [value length] && [value length]<96 ? [value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] : @"无记录";
}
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

@interface LTLogView : UIViewController {
    NSTimer *_timer;
    BOOL _loading;
    BOOL _paused;
}
@end
@implementation LTLogView
- (void)loadView {
    UITextView *text=[[[UITextView alloc] initWithFrame:[[UIScreen mainScreen] bounds]] autorelease];
    text.editable=NO;
    text.font=[UIFont systemFontOfSize:14];
    text.backgroundColor=[UIColor colorWithWhite:0.12 alpha:1];
    text.textColor=[UIColor colorWithWhite:0.94 alpha:1];
    text.text=@"正在读取日志…";
    self.view=text;
    self.title=@"实时日志";
    self.navigationItem.rightBarButtonItem=[[[UIBarButtonItem alloc] initWithTitle:@"暂停" style:UIBarButtonItemStyleBordered target:self action:@selector(pause)] autorelease];
}
- (void)update:(NSTimer *)timer {
    if(_paused || _loading || [UIApplication sharedApplication].applicationState!=UIApplicationStateActive)return;
    _loading=YES;
    [NSThread detachNewThreadSelector:@selector(readEvents:) toTarget:self withObject:nil];
}
- (void)pause {
    _paused=!_paused;
    self.navigationItem.rightBarButtonItem.title=_paused?@"继续":@"暂停";
    if(!_paused)[self update:nil];
}
- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    _timer=[NSTimer scheduledTimerWithTimeInterval:1 target:self selector:@selector(update:) userInfo:nil repeats:YES];
    [self update:nil];
}
- (void)viewWillDisappear:(BOOL)animated {
    [_timer invalidate]; _timer=nil;
    [super viewWillDisappear:animated];
}
- (void)readEvents:(id)sender {
    NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
    NSDictionary *d=Request(@"LOGS");
    NSMutableString *s=[NSMutableString stringWithFormat:@"安装：%@\n后台：%@\n\n",Diagnostic(@"install"),Diagnostic(@"startup")];
    id rows=[d objectForKey:@"events"];
    if(!TrueValue([d objectForKey:@"ok"]))[s appendString:Shown(Field(d,@"message"))];
    else if(![rows isKindOfClass:[NSArray class]])[s appendString:@"请更新完整包以查看日志"];
    else {
        [s appendString:@"最近 80 条事件 · 新消息在上\n\n"];
        NSDateFormatter *fmt=[[[NSDateFormatter alloc] init] autorelease];
        fmt.dateFormat=@"HH:mm:ss";
        for(id row in rows) {
            if(![row isKindOfClass:[NSArray class]] || [row count]!=2 || ![[row objectAtIndex:0] isKindOfClass:[NSNumber class]] || !StringValue([row objectAtIndex:1]))continue;
            NSDate *date=[NSDate dateWithTimeIntervalSince1970:[[row objectAtIndex:0] doubleValue]];
            [s appendFormat:@"%@  %@\n\n",[fmt stringFromDate:date],[row objectAtIndex:1]];
        }
    }
    [self performSelectorOnMainThread:@selector(render:) withObject:s waitUntilDone:NO];
    [pool drain];
}
- (void)render:(NSString *)s {
    _loading=NO;
    if(!_timer || _paused)return;
    UITextView *text=(UITextView *)self.view;
    if(![text.text isEqualToString:s]){text.text=s;text.contentOffset=CGPointMake(0,0);}
}
@end

@interface LTController : UITableViewController {
    NSDictionary *_snapshot;
    NSArray *_peers;
    NSTimer *_timer;
    BOOL _busy, _settings;
    NSString *_pendingCommand;
    UISwitch *_connect;
    UIActivityIndicatorView *_spinner;
}
- (void)request:(NSString *)command;
@end

@implementation LTController
- (void)dealloc { [_snapshot release]; [_peers release]; [_pendingCommand release]; [_timer invalidate]; [_timer release]; [_connect release]; [_spinner release]; [super dealloc]; }
- (void)viewDidLoad {
    [super viewDidLoad]; self.title=_settings?@"设置":@"LegacyTail";
    if(!_settings) self.navigationItem.leftBarButtonItem=[[[UIBarButtonItem alloc] initWithTitle:@"设置" style:UIBarButtonItemStyleBordered target:self action:@selector(settings)] autorelease];

    self.navigationItem.rightBarButtonItem=[[[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(refresh)] autorelease];
    _connect=[[UISwitch alloc] initWithFrame:CGRectMake(0,0,0,0)]; [_connect addTarget:self action:@selector(toggle:) forControlEvents:UIControlEventValueChanged];
    _spinner=[[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleGray];
    self.tableView.rowHeight=48;
    self.tableView.allowsSelection=YES;
}
- (void)settings {
    LTController *vc=[[[LTController alloc] initWithStyle:UITableViewStyleGrouped] autorelease];
    vc->_settings=YES;
    [self.navigationController pushViewController:vc animated:YES];
}
- (void)tlsChanged:(UISwitch *)sender {
    BOOL strict=sender.on;
    sender.on=!TrueValue([_snapshot objectForKey:@"insecureDerp"]);
    [self request:strict?@"TLS STRICT":@"TLS TEST"];
}
- (void)setup {
    if([self runningIntent] || TrueValue([_snapshot objectForKey:@"pending"])) return;
    [self request:@"LOGIN"];
}
- (void)bootChanged:(UISwitch *)sender {
    BOOL enabled=sender.on;
    sender.on=TrueValue([_snapshot objectForKey:@"autostart"]);
    [self request:enabled ? @"ASK ON" : @"ASK OFF"];
}
- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if((_settings && indexPath.row==2) || (!_settings && indexPath.section==1 && indexPath.row==1)){
        [self.navigationController pushViewController:[[[LTLogView alloc] init] autorelease] animated:YES];
    } else if(!_settings && indexPath.section==0 && indexPath.row==2) [self setup];
    else if(!_settings && indexPath.section==1 && indexPath.row==2) [self settings];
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
    if(_busy && [_pendingCommand isEqualToString:@"START"]) return @"正在启动…";
    if(_busy && [_pendingCommand isEqualToString:@"STOP"]) return @"正在停止…";
    if(_busy && !_snapshot) return @"检查中…";
    if(!TrueValue([_snapshot objectForKey:@"ok"])) return [s isEqualToString:@"unavailable"] ? @"服务不可用" : @"请求未获批准";
    if([s isEqualToString:@"connected"]) return @"已连接";
    if([s isEqualToString:@"starting"]) return @"正在连接…";
    if([s isEqualToString:@"retrying"]) return @"正在重连…";
    if([s isEqualToString:@"stopping"]) return @"正在停止…";
    if([s isEqualToString:@"stopped"]) return @"未连接";
    if([s isEqualToString:@"error"]) return @"服务异常";
    return @"未知";
}
- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return _settings?1:3; }
- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if(section==0) return 3;
    if(section==1) return 3;
    return MAX((NSInteger)[_peers count],1);
}
- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    if(_settings)return @"网络与诊断";
    if(section==0) return @"连接";
    if(section==1) return @"本机";
    return _peers ? [NSString stringWithFormat:@"网络设备 (%lu)",(unsigned long)[_peers count]] : @"网络设备";
}
- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if(_settings){
        NSString *status=Field(_snapshot,@"notice");
        if(!TrueValue([_snapshot objectForKey:@"ok"]))status=Field(_snapshot,@"message");
        return [NSString stringWithFormat:@"%@%@断开连接后才能修改 DERP TLS。默认强制验证，关闭后仅允许控制端标记的测试中继跳过证书验证，设置重启后仍生效。",[status length]?status:@"",[status length]?@"\n\n":@""];
    }
    if(section==0) {
        if(!_snapshot)return @"正在读取设备状态…";
        if(!TrueValue([_snapshot objectForKey:@"ok"])) {
            NSString *detail=Field(_snapshot,@"message");
            if(![[[NSBundle mainBundle] bundlePath] hasPrefix:@"/Applications/"])
                return [NSString stringWithFormat:@"0.6.5 · 独立版可能受沙盒限制，请改用完整包。%@",detail];
            return [NSString stringWithFormat:@"0.6.5 · %@\n安装：%@\n后台：%@",detail,Diagnostic(@"install"),Diagnostic(@"startup")];
        }
        if(![_snapshot objectForKey:@"identity"])return @"请安装 LegacyTail 0.6.5 完整包。";
        if([Field(_snapshot,@"notice") length])return Field(_snapshot,@"notice");
        if(!TrueValue([_snapshot objectForKey:@"identity"]))return @"点按登录，在系统弹窗中确认，再用可信设备的浏览器完成授权。";
        if([Field(_snapshot,@"state") isEqualToString:@"error"])return @"请重新登录并授权此设备。";
        NSString *msg=Field(_snapshot,@"message"); if(![msg length]) msg=Field(_snapshot,@"error");
        return [msg length] ? msg : @"请点按登录并完成授权。";
    }
    if(section==1 && TrueValue([_snapshot objectForKey:@"insecureDerp"])) return @"测试中继的 TLS 身份验证已关闭。";
    if(section==2) return @"仅显示已观察到的地址和路径，不能据此判断设备是否在线。";
    return nil;
}
- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell=[[[UITableViewCell alloc] initWithStyle:indexPath.section==2 ? UITableViewCellStyleSubtitle : UITableViewCellStyleValue1 reuseIdentifier:nil] autorelease];
    cell.selectionStyle=UITableViewCellSelectionStyleNone;
    NSInteger row=indexPath.row;
    if(_settings){
        if(row==0) {
            cell.textLabel.text=@"开机自动连接";
            UISwitch *boot=[[[UISwitch alloc] initWithFrame:CGRectMake(0,0,0,0)] autorelease];
            boot.on=TrueValue([_snapshot objectForKey:@"autostart"]);
            boot.enabled=!_busy && [_snapshot objectForKey:@"pending"] && !TrueValue([_snapshot objectForKey:@"pending"]) && (boot.on || TrueValue([_snapshot objectForKey:@"identity"]));
            [boot addTarget:self action:@selector(bootChanged:) forControlEvents:UIControlEventValueChanged];
            cell.accessoryView=boot;
        }
        if(row==1){
            cell.textLabel.text=@"DERP TLS 强制验证";
            cell.textLabel.font=[UIFont boldSystemFontOfSize:15];
            UISwitch *tls=[[[UISwitch alloc] initWithFrame:CGRectMake(0,0,0,0)] autorelease];
            id value=[_snapshot objectForKey:@"insecureDerp"];
            tls.on=!TrueValue(value);
            NSString *state=Field(_snapshot,@"state");
            tls.enabled=!_busy && [value isKindOfClass:[NSNumber class]] && TrueValue([_snapshot objectForKey:@"ok"]) && !TrueValue([_snapshot objectForKey:@"pending"]) && ([state isEqualToString:@"stopped"] || [state isEqualToString:@"error"]);
            [tls addTarget:self action:@selector(tlsChanged:) forControlEvents:UIControlEventValueChanged];
            cell.accessoryView=tls;
        }
        if(row==2){
            cell.textLabel.text=@"实时日志";
            cell.accessoryType=UITableViewCellAccessoryDisclosureIndicator;
            cell.selectionStyle=UITableViewCellSelectionStyleBlue;
        }
        return cell;
    }
    if(indexPath.section==0) {
        if(row==0) {
            cell.textLabel.text=@"连接";
            NSString *state=Field(_snapshot,@"state");
            _connect.on=[_pendingCommand isEqualToString:@"START"] || (![_pendingCommand isEqualToString:@"STOP"] && [self runningIntent]);
            _connect.enabled=!_busy && ([self runningIntent] || (!TrueValue([_snapshot objectForKey:@"pending"]) && TrueValue([_snapshot objectForKey:@"identity"]))) && _snapshot && TrueValue([_snapshot objectForKey:@"ok"]) && ![state isEqualToString:@"stopping"] && ![state isEqualToString:@"unavailable"];
            cell.accessoryView=_connect;
        } else if(row==2) {
            cell.textLabel.text=TrueValue([_snapshot objectForKey:@"identity"]) ? @"登录或重新授权" : @"登录 Tailscale";
            BOOL allow=!_busy && ![self runningIntent] && !TrueValue([_snapshot objectForKey:@"pending"]) && [_snapshot objectForKey:@"identity"];
            cell.userInteractionEnabled=allow;
            cell.textLabel.textColor=allow ? [UIColor colorWithRed:0.14 green:0.33 blue:0.61 alpha:1] : [UIColor grayColor];
            cell.selectionStyle=UITableViewCellSelectionStyleBlue;
            cell.accessoryType=UITableViewCellAccessoryDisclosureIndicator;
        } else {
            cell.textLabel.text=@"状态"; cell.detailTextLabel.text=[self displayState];
            if(_busy) cell.accessoryView=_spinner;
            if(!_busy && TrueValue([_snapshot objectForKey:@"ok"]) && [Field(_snapshot,@"state") isEqualToString:@"connected"]) cell.detailTextLabel.textColor=[UIColor colorWithRed:0.1 green:0.45 blue:0.1 alpha:1];
        }
    } else if(indexPath.section==1) {
        if(row==0) {cell.textLabel.text=@"本机 IP"; cell.detailTextLabel.text=Shown(Field(_snapshot,@"address"));}
        if(row==1 || row==2){
            cell.textLabel.text=row==1?@"实时日志":@"设置";
            cell.accessoryType=UITableViewCellAccessoryDisclosureIndicator;
            cell.selectionStyle=UITableViewCellSelectionStyleBlue;
        }
        if(row==2) { id v=[_snapshot objectForKey:@"insecureDerp"]; cell.detailTextLabel.text=[v isKindOfClass:[NSNumber class]] ? (TrueValue(v)?@"测试模式":@"强制验证") : @"—";}
    } else {
        if(![_peers count]) { cell.textLabel.text=_peers ? @"尚未发现设备" : @"设备列表不可用"; cell.detailTextLabel.text=@""; return cell; }
        NSDictionary *p=[_peers objectAtIndex:row]; NSString *name=Field(p,@"name"), *address=Field(p,@"address"), *route=Field(p,@"route");
        cell.textLabel.text=[name length] ? name : Shown(address);
        NSMutableArray *parts=[NSMutableArray array]; if([name length] && [address length]) [parts addObject:address];
        if([route length]) [parts addObject:route];
        id latency=[p objectForKey:@"latency_ms"];
        if([latency isKindOfClass:[NSNumber class]] && [latency doubleValue]>=0) [parts addObject:[NSString stringWithFormat:@"%.0f ms",[latency doubleValue]]];
        id online=[p objectForKey:@"online"]; if([online isKindOfClass:[NSNumber class]]) [parts addObject:TrueValue(online)?@"Online":@"Offline"];
        cell.detailTextLabel.text=[parts count] ? [parts componentsJoinedByString:@" · "] : @"路径未知";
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
